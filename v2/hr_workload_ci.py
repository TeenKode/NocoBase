"""Native synthetic HR workload facts and fixed verified-restore checks."""
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

import hr_assignment_ci as hr
from period_restore_ci import RESTORED, SOURCE
from report_versions_ci import query, rows
from site_selection_ci import identity


PREFIX = 'CI HRW: '
SELECTED, LOOKALIKE = '9007199254741804', '9007199254741805'  # same double, distinct int8
DAY, BEFORE = hr.DAY, '2027-12-30'
ZERO = '2028-01-02'
UNLINKED, DANGLING = '2028-01-04', '2028-01-07'
MISSING = hr.MISSING
START, END = hr.START, hr.END
SCRIPTS = ('hr_workload_as_of.py', 'hr_workload_as_of.sql', 'hr_assignment_as_of.py', 'hr_assignment_as_of.sql',
           'pre_enrollment_as_of.py')
BASIS = 'internal-hr-department-recorded-workload-as-of-v1'
CASES = (
    ('selected', BEFORE, (2, 2, '0.8000')),
    ('selected', DAY, (3, 2, '0.3003')),
    ('selected', ZERO, (3, 2, '0.0000')),
    ('selected', END, 'no_active_assignments'),
    ('lookalike', DAY, (1, 1, '7.0000')),
    ('child', DAY, (1, 1, '9.0000')),
    ('bad-outside', DAY, 'incomplete_workload_period'),
    ('big-sum', DAY, (2, 2, '1200000.0000')),
    ('missing', DAY, 'missing_active_workload'),
    ('minutes-only', DAY, 'missing_workload_rate'),
    ('overlap', DAY, 'overlapping_active_workloads'),
    ('maybe-overlap', DAY, 'incomplete_workload_period'),
    ('wrong-employment', DAY, 'employment_person_mismatch, missing_joined_assignment_history'),
    ('unknown-assignment-date', DAY, 'incomplete_assignment_period, missing_joined_assignment_history'),
    ('no-history', DAY, 'missing_joined_assignment_history'),
    ('selected', UNLINKED, 'unresolved_workload_assignment'),
    ('selected', DANGLING, 'unresolved_workload_assignment'),
    ('selected', '2028-04-02', 'unresolved_assignment_department'),
    ('unknown', DAY, 'missing_joined_assignment_history, unknown_department'),
)


def seed(call, root):
    """Use the existing disposable native HTTPS fixture, after its prior assertions."""
    if float(SELECTED) != float(LOOKALIKE):
        raise ValueError('Missing rounded-ID witness in synthetic HR workload fixture')
    if rows(call, root, 'departments', **query(id={'$in': [SELECTED, LOOKALIKE]})):
        raise ValueError('Synthetic HR workload fixture is not fresh')

    def create(collection, title, **fields):
        values = {'title': PREFIX + title, **fields}
        record = call(collection + ':create', token=root, values=values, expected=(200, 201))
        key = identity(record.get('id'))
        saved = call(collection + ':get', token=root, query={'filterByTk': key})
        if not isinstance(saved, dict) or identity(saved.get('id')) != key:
            raise ValueError('Unexpected synthetic HR workload readback')
        for name, expected in values.items():
            actual = saved.get(name)
            if expected is not None and (name == 'id' or name.endswith('Id')):
                actual = identity(actual)
            if expected is not None and name == 'rate':
                try:
                    actual, expected = Decimal(str(actual)), Decimal(expected)
                except InvalidOperation:
                    raise ValueError('Missing native synthetic workload rate') from None
            if name == 'minutesPerWeek' and type(actual) is str and actual == str(expected):
                actual = expected  # Native bigint may serialize as exact text.
            if name not in saved or actual != expected:
                raise ValueError('Unexpected native synthetic HR workload value')
        return key

    main = create('departments', 'same-name', id=SELECTED)
    other = create('departments', 'same-name', id=LOOKALIKE)
    child = create('departments', 'child', parentId=main)
    first = create('schoolPeople', 'same-name person', id='9007199254741820')
    second = create('schoolPeople', 'same-name person', id='9007199254741821')
    post = create('schoolPositions', 'post')
    other_post = create('schoolPositions', 'other post')
    employer = create('schoolOrganizations', 'synthetic employer', code='ci-hrw-employer')
    kind = create('schoolEmploymentKinds', 'synthetic employment kind', code='ci-hrw-kind')
    employment = {'organizationId': employer, 'employmentKindId': kind}
    first_job = create('schoolEmploymentPeriods', 'first linked period', personId=first,
                       startsOn='2027-12-01', endsBefore='2028-02-01', **employment)
    second_job = create('schoolEmploymentPeriods', 'second linked period', personId=second,
                        startsOn=START, endsBefore=END, **employment)

    def assignment(dept, person=first, linked=first_job, position=post, start=START, end=END):
        return create('schoolAssignments', 'assignment', departmentId=dept, personId=person, employmentPeriodId=linked,
                      positionId=position, startsOn=start, endsBefore=end)

    def fact(key, value, start=START, end=END, **other_fields):
        return create('schoolWorkloadFacts', 'fact', assignmentId=key, startsOn=start, endsBefore=end,
                      rate=value, **other_fields)

    first_a = assignment(main)
    first_b = assignment(main, position=other_post, start=DAY)
    second_a = assignment(main, second, second_job)
    fact(first_a, '0.5000', end=DAY)
    fact(second_a, '0.3000', end=DAY)
    for key, rate in ((first_a, '0.1000'), (first_b, '0.1001'), (second_a, '0.1002')):
        fact(key, rate, start=DAY, end=ZERO)
        fact(key, '0.0000', start=ZERO)
    # A known finite end rules this incomplete old row out, never fills a gap.
    fact(first_a, None, start=None, end=BEFORE, minutesPerWeek=1200)
    fact(assignment(other), '7.0000')
    fact(assignment(child), '9.0000')
    fact(assignment(create('departments', 'bad-outside')), '8.0000', end=None)
    fact(assignment(main, second, second_job, end=BEFORE), '11.0000')  # known inactive assignment
    # Two separately persisted rates; the total must not inherit the row's typmod.
    big = create('departments', 'big-sum')
    fact(assignment(big), '600000.0000')
    fact(assignment(big, second, second_job), '600000.0000')

    missing = create('departments', 'missing')
    assignment(missing)
    fact(assignment(missing, second, second_job), '0.4444')  # must not publish a partial total
    fact(assignment(create('departments', 'minutes-only')), None, minutesPerWeek=1080)
    overlap = assignment(create('departments', 'overlap'))
    fact(overlap, '0.2500')
    fact(overlap, '0.2500')
    maybe = assignment(create('departments', 'maybe-overlap'))
    fact(maybe, '0.2500')
    fact(maybe, '0.5000', end=None)
    fact(assignment(create('departments', 'wrong-employment'), linked=second_job), '0.9200')
    fact(assignment(create('departments', 'unknown-assignment-date'), end=None), '0.9300')
    create('departments', 'no-history')

    # Orphans cannot provide evidence for the missing assignment. Dates keep
    # the two possibly-current cases away from all prior functional controls.
    fact(None, '3.0000', start=None, end=BEFORE)
    fact(None, '4.0000', start=UNLINKED, end='2028-01-05')
    fact(MISSING, '5.0000', start=DANGLING, end='2028-01-08')
    print('HR workload: native exact assignment links, dated change, explicit zero and refusal controls stored',
          flush=True)


def department_id(pg, database, label):
    if label in ('selected', 'lookalike', 'unknown'):
        return {'selected': SELECTED, 'lookalike': LOOKALIKE, 'unknown': MISSING}[label]
    if label not in {item[0] for item in CASES}:
        raise ValueError('Unexpected synthetic HR workload selector')
    raw = pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c',
             f"""SELECT id FROM ONLY public.departments WHERE title='{PREFIX}{label}'""")
    return identity(raw.strip().decode('ascii'))


def args_for(database, department, observed):
    return ['--verified-synthetic-restore', '--snapshot-db', database, '--department-id', department,
            '--observed-on', observed]


def expected(want):
    if isinstance(want, str):
        return 1, '', f'HR workload unavailable: {want}\n'
    assignments, people, rate = want
    result = {'basis': BASIS, 'activeAssignmentRecords': assignments, 'distinctAssignedPeople': people,
              'recordedRateSum': rate}
    return 0, json.dumps(result, sort_keys=True) + '\n', ''


# Minimal exact projected native types, independently owned and archived.
# These SQL seeds are not modifications to the healthy source or an attempt
# to bypass the app's min/precision/date validators on the real fixture.
POISONED = b"""
CREATE TABLE public.departments (id bigint PRIMARY KEY);
CREATE TABLE public."schoolPeople" (id bigint PRIMARY KEY);
CREATE TABLE public."schoolPositions" (id bigint PRIMARY KEY);
CREATE TABLE public."schoolEmploymentPeriods" (
    id bigint PRIMARY KEY, "personId" bigint, "startsOn" date, "endsBefore" date);
CREATE TABLE public."schoolAssignments" (
    id bigint PRIMARY KEY, "departmentId" bigint, "personId" bigint, "positionId" bigint,
    "employmentPeriodId" bigint, "startsOn" date, "endsBefore" date);
CREATE TABLE public."schoolWorkloadFacts" (
    id bigint PRIMARY KEY, "assignmentId" bigint, "startsOn" date, "endsBefore" date, rate numeric(10,4));
INSERT INTO public.departments VALUES (41), (42), (43), (44), (45), (46);
INSERT INTO public."schoolPeople" VALUES (61);
INSERT INTO public."schoolPositions" VALUES (81);
INSERT INTO public."schoolEmploymentPeriods" VALUES (91,61,'2027-01-01','2028-01-01');
INSERT INTO public."schoolAssignments"
SELECT d + 100, d, 61, 81, 91, '2027-01-01', '2028-01-01' FROM generate_series(41,46) d;
INSERT INTO public."schoolWorkloadFacts" VALUES
    (701,141,'2027-01-01','2028-01-01',0.0001),
    (702,142,'2027-01-01','2028-01-01','NaN'),
    (703,143,'2027-01-01','2028-01-01',-0.0001),
    (704,144,'2027-01-01','2028-01-01',0.0002),
    (705,144,'2027-01-01','infinity',0.0002),
    (706,145,'2027-01-01','2028-01-01',0.0003),
    (707,145,'2027-06-02','2027-06-01',0.0003),
    (708,146,'2027-01-01','2028-01-01',0.0004),
    (709,146,'2027-06-01','2027-06-01',0.0004);
"""
POISON_CASES = (
    ('41', (1, 1, '0.0001')), ('42', 'invalid_workload_rate'), ('43', 'invalid_workload_rate'),
    ('44', 'invalid_workload_period'), ('45', 'invalid_workload_period'), ('46', 'invalid_workload_period'),
)


def verify_restored(pg, source, target, work, *, schema, inventory):
    if (os.geteuid() != 0 or (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            != ('true', 'github-hosted') or source != SOURCE or not RESTORED.fullmatch(target)):
        raise ValueError('Expected the verified hosted synthetic HR workload restore')
    import hashlib
    from report_snapshot_ci import await_restore_idle

    def fingerprint(database):
        return schema(database), inventory(database, work)

    @contextmanager
    def temporary_db(prefix):
        name = prefix + uuid.uuid4().hex[:16]
        pg('createdb', '--template=template0', '--encoding=UTF8', '--owner=otkrytie_v2_ci', name)
        try:
            yield name
        finally:
            pg('dropdb', '--no-password', name)

    with tempfile.TemporaryDirectory(prefix='hr-workload-ci-', dir='/tmp') as directory:
        stage = Path(directory)
        stage.chmod(0o755)
        scripts = Path(__file__).resolve().parents[1] / 'scripts'
        for name in SCRIPTS:
            shutil.copyfile(scripts / name, stage / name)
            (stage / name).chmod(0o644)

        def check(database, selected, day, want):
            await_restore_idle(pg, database)
            command = ['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B', str(stage / SCRIPTS[0]),
                       *args_for(database, selected, day)]
            proc = subprocess.run(command, cwd=stage, capture_output=True, text=True, timeout=45, check=False)
            if (proc.returncode, proc.stdout, proc.stderr) != expected(want):
                raise ValueError('Unexpected native synthetic HR workload result')

        for label, day, want in CASES:
            check(target, department_id(pg, target, label), day, want)

        with temporary_db('otkrytie_ci_hrw_source_') as seed, tempfile.TemporaryFile() as archive:
            with tempfile.TemporaryFile() as setup:
                setup.write(b'SET ROLE otkrytie_v2_ci;\n' + POISONED)
                setup.seek(0)
                pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', seed, stdin=setup)
            original = fingerprint(seed)
            pg('pg_dump', '-Fc', '--no-owner', '--no-privileges', '--dbname=' + seed, stdout=archive)
            archive.seek(0)
            digest = hashlib.file_digest(archive, 'sha256').digest()
            archive.seek(0)
            with temporary_db('otkrytie_rehearsal_') as restored:
                pg('pg_restore', '--exit-on-error', '--single-transaction', '--no-owner', '--no-privileges',
                   '--role=otkrytie_v2_ci', '--dbname=' + restored, stdin=archive)
                if fingerprint(restored) != original:
                    raise ValueError('Synthetic HR workload poison fixture did not restore exactly')
                for selected, want in POISON_CASES:
                    check(restored, selected, DAY, want)
                archive.seek(0)
                if (fingerprint(restored) != original or fingerprint(seed) != original
                        or hashlib.file_digest(archive, 'sha256').digest() != digest):
                    raise ValueError('HR workload changed native records or the independent fixture')
    print('HR workload: dated exact rates, qualified zero, no-sum refusals and nonfinite controls on unchanged restores',
          flush=True)
