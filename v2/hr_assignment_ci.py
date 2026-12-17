"""Synthetic HR assignment/person totals on the verified native restore."""
import json
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile

from period_restore_ci import RESTORED


PREFIX = 'CI HR: '
MISSING = '9223372036854775807'
DAY = '2027-12-31'
START, END = '2027-10-01', '2028-03-01'


def seed(call, root):
    def create(collection, title, **fields):
        row = call(collection + ':create', token=root, values={'title': PREFIX + title, **fields}, expected=(200, 201))
        return str(row['id'])

    def preserved(collection, key, field, expected):
        found = call(collection + ':get', token=root, query={'filterByTk': key})
        if str(found.get(field)) != expected:
            raise ValueError('Native HR fixture relationship not preserved')

    department = create('departments', 'selected')
    child = create('departments', 'child', parentId=department)
    preserved('departments', child, 'parentId', department)
    unrelated = create('departments', 'unrelated')
    position = create('schoolPositions', 'synthetic post')
    other_position = create('schoolPositions', 'different synthetic post')
    organization = create('schoolOrganizations', 'synthetic employer', code='ci-hr-asof-employer')
    kind = create('schoolEmploymentKinds', 'synthetic kind', code='ci-hr-asof-kind')

    def person():
        return create('schoolPeople', 'одноимённая синтетическая карточка')

    def employment(person_id, start=START, end=END):
        args = {'organizationId': organization, 'employmentKindId': kind}
        for name, value in [('personId', person_id), ('startsOn', start), ('endsBefore', end)]:
            if value is not None:
                args[name] = value
        key = create('schoolEmploymentPeriods', 'synthetic employment', **args)
        if person_id == MISSING:
            preserved('schoolEmploymentPeriods', key, 'personId', MISSING)
        return key

    def assignment(department_id, person_id, employment_id, *, post=position, start=START, end=END):
        args = {}
        for name, value in [('departmentId', department_id), ('personId', person_id), ('employmentPeriodId', employment_id),
                            ('positionId', post), ('startsOn', start), ('endsBefore', end)]:
            if value is not None:
                args[name] = value
        key = create('schoolAssignments', 'synthetic assignment', **args)
        for field, value in args.items():
            if value == MISSING:
                preserved('schoolAssignments', key, field, MISSING)

    first, second, departing = (person() for _ in range(3))
    if len({first, second, departing}) != 3:
        raise ValueError('Same-name synthetic HR people lost distinct IDs')
    first_period = employment(first)
    assignment(department, first, first_period)
    assignment(department, first, first_period, post=other_position, start=DAY)
    assignment(department, second, employment(second))  # two people use the same recorded post
    assignment(department, departing, employment(departing, end=DAY), end=DAY)
    assignment(child, first, first_period)  # not an implicit extension of its parent department
    assignment(unrelated, first, None, post=None)  # known outside even though the link is bad
    assignment(department, first, None, post=None, start=None, end='2027-12-30')  # definitely off both test days

    partial_lifetime = create('departments', 'partial-lifetime')
    assignment(partial_lifetime, first, employment(first, '2027-12-01', '2028-02-01'))

    zero = create('departments', 'zero')
    assignment(zero, first, employment(first, end='2027-11-01'), end='2027-11-01')
    future = create('departments', 'future')
    assignment(future, first, employment(first, start='2028-01-01'), start='2028-01-01')
    adjacent = create('departments', 'adjacent-history')
    assignment(adjacent, first, employment(first, start='2027-11-01'), end='2027-11-01')
    create('departments', 'no-history')

    assignment(create('departments', 'missing-employment'), first, None)
    assignment(create('departments', 'dangling-employment'), first, MISSING)
    # The first person does have an independently active valid employment.
    # It must never substitute for a wrongly linked or expired record.
    assignment(create('departments', 'mismatch'), first, employment(second))
    assignment(create('departments', 'inactive-employment'), first, employment(first, end=DAY))
    assignment(create('departments', 'future-employment'), first, employment(first, start='2028-01-01'))
    assignment(create('departments', 'unknown-employment-date'), first, employment(first, end=None))
    assignment(create('departments', 'unknown-employment-person'), first, employment(MISSING))
    assignment(create('departments', 'unknown-person'), MISSING, first_period)
    assignment(create('departments', 'unknown-position'), first, first_period, post=MISSING)
    assignment(create('departments', 'unknown-assignment-date'), first, first_period, end=None)

    # Unattributed potentially active rows are checked in disjoint later
    # windows. Keep the older, department-less domain fixture unchanged.
    assignment(MISSING, first, first_period, start='2028-04-01', end='2028-05-01')
    assignment(None, first, first_period, start='2028-05-01', end='2028-06-01')


def verify_restored(pg, database, *, runner=subprocess.run):
    if not RESTORED.fullmatch(database):
        raise ValueError('HR assignment count requires the verified isolated restore')

    def department_id(label):
        # Labels are exclusively fixed synthetic fixture labels below.
        value = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c',
                   f"SELECT id FROM public.departments WHERE title='{PREFIX}{label}'").strip()
        if not re.fullmatch(rb'[1-9][0-9]{0,18}', value):
            raise ValueError('Unexpected synthetic HR identifier')
        return value.decode('ascii')

    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='hr-assignments-ci-', dir='/tmp') as staging:
        staging = Path(staging)
        staging.chmod(0o755)
        for filename in ('hr_assignment_as_of.py', 'hr_assignment_as_of.sql', 'pre_enrollment_as_of.py'):
            dest = staging / filename
            shutil.copyfile(scripts / filename, dest)
            dest.chmod(0o644)

        def check(label='selected', *, on=DAY, counts=None, blockers=None, exact_id=None):
            chosen = exact_id if exact_id is not None else department_id(label)
            command = ['runuser', '-u', 'postgres', '--', 'python3', str(staging / 'hr_assignment_as_of.py'),
                       '--snapshot-db', database, '--department-id', chosen, '--observed-on', on]
            result = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
            if blockers:
                if (result.returncode, result.stdout, result.stderr) != (
                        1, '', f'HR snapshot unavailable: {blockers}\n'):
                    raise ValueError('Unexpected HR snapshot refusal for synthetic case: ' + label)
                return
            expected = {'basis': 'internal-hr-department-assignments-as-of-v1', 'departmentId': chosen, 'observedOn': on,
                        'activeAssignmentRecords': counts[0], 'distinctAssignedPeople': counts[1]}
            if result.returncode or result.stderr or json.loads(result.stdout) != expected:
                raise ValueError('Unexpected HR aggregate on verified native restore')

        check(on='2027-12-30', counts=(3, 3))
        check(counts=(3, 2))
        check('partial-lifetime', counts=(1, 1))
        check('zero', counts=(0, 0))
        for label in ('no-history', 'future', 'adjacent-history'):
            check(label, blockers='missing_joined_assignment_history')
        for label in ('missing-employment', 'dangling-employment'):
            check(label, blockers='missing_joined_assignment_history, unresolved_linked_employment')
        check('mismatch', blockers='employment_person_mismatch, missing_joined_assignment_history')
        check('inactive-employment', blockers='inactive_linked_employment')
        check('future-employment', blockers='inactive_linked_employment, missing_joined_assignment_history')
        check('unknown-employment-date', blockers='incomplete_employment_period, missing_joined_assignment_history')
        check('unknown-employment-person', blockers='missing_joined_assignment_history, unresolved_employment_person')
        check('unknown-person', blockers='missing_joined_assignment_history, unresolved_assignment_person')
        check('unknown-position', blockers='missing_joined_assignment_history, unresolved_assignment_position')
        check('unknown-assignment-date', blockers='incomplete_assignment_period, missing_joined_assignment_history')
        for on in ('2028-04-02', '2028-05-02'):
            check(on=on, blockers='unresolved_assignment_department')
        # This tested department has only definite future appointments here;
        # the unattributable active row is the untouched original HR fixture.
        check('partial-lifetime', on='2027-01-01',
              blockers='missing_joined_assignment_history, unresolved_assignment_department')
        check(exact_id=MISSING, blockers='missing_joined_assignment_history, unknown_department')

    print('HR: recorded assignments and distinct people, historical zero and refusals verified on read-only native restore')


def verify_masked_backend(pg, database, *, peer_runner=subprocess.Popen):
    """Prove the ordinary fixture role refuses a peer whose backend type is hidden."""
    if not RESTORED.fullmatch(database):
        raise ValueError('HR session check requires a verified isolated restore')
    department = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c',
                    """SELECT id FROM public.departments WHERE title='CI HR: selected'""").strip()
    if not re.fullmatch(rb'[1-9][0-9]{0,18}', department):
        raise ValueError('Unexpected HR session-check department')
    statement = (Path(__file__).resolve().parents[1] / 'scripts' / 'hr_assignment_as_of.sql').read_bytes()
    as_fixture_role = b'SET ROLE otkrytie_v2_ci;\n'

    def query(prefix=b''):
        with tempfile.TemporaryFile() as command:
            command.write(as_fixture_role + prefix + statement)
            command.seek(0)
            return pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', database,
                      '-v', 'snapshot=' + database, '-v', 'department_id=' + department.decode('ascii'),
                      '-v', 'observed_on=' + DAY, stdin=command)

    if json.loads(query()) != {'metrics': {'activeAssignmentRecords': 3, 'distinctAssignedPeople': 2}}:
        raise ValueError('HR ordinary-role control did not admit the idle restore')
    command = ['runuser', '-u', 'postgres', '--', 'psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1',
               '--host', '/var/run/postgresql', '--port', '5432', '-d', database]
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'PGCONNECT_TIMEOUT': '5',
           'PGPASSFILE': '/dev/null'}
    with peer_runner(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as peer:
        try:
            peer.stdin.write(b'SELECT pg_backend_pid();\n')
            peer.stdin.flush()
            if not select.select([peer.stdout], [], [], 10)[0]:
                raise ValueError('Synthetic HR peer did not respond')
            pid = peer.stdout.readline().strip()
            if not re.fullmatch(rb'[1-9][0-9]{0,9}', pid):
                raise ValueError('Unexpected synthetic HR peer PID')
            prefix = (b"SELECT current_user = 'otkrytie_v2_ci' AND usename = 'postgres' "
                      b"AND backend_type IS NULL FROM pg_stat_activity "
                      b"WHERE datname = current_database() AND pid = " + pid + b";\n")
            result = query(prefix).splitlines()
            if len(result) != 2 or result[0] != b't' or json.loads(result[1]) != {
                    'blockers': ['snapshot_not_admitted']}:
                raise ValueError('HR snapshot admitted or did not prove a masked competing backend')
        finally:
            try:
                peer.communicate(b'\\q\n', timeout=10)
            except subprocess.TimeoutExpired:
                peer.kill()
                peer.communicate(timeout=5)
                raise ValueError('Synthetic HR peer did not close cleanly') from None
    if json.loads(query()) != {'metrics': {'activeAssignmentRecords': 3, 'distinctAssignedPeople': 2}}:
        raise ValueError('HR ordinary-role control did not recover after the peer left')
    print('HR: ordinary-role test proved a hidden competing backend is refused on native restore')
