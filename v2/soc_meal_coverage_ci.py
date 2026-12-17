"""Synthetic native meal coverage records and restore-only operator CLI cases."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from period_restore_ci import RESTORED


PREFIX = 'CI SOC meals: '
DAY = '2028-01-02'
START, END = '2027-12-31', '2028-02-01'
MISSING_ID = '9223372036854775807'
ACTIVE_METRICS = {'activeMealCoverageRecords': 3, 'distinctPeopleWithRecordedCoverage': 2}


def seed(call, root):
    def create(collection, label, **fields):
        result = call(collection + ':create', token=root, values={'title': PREFIX + label, **fields},
                      expected=(200, 201))
        return str(result['id'])

    def preserved(collection, key, field, value):
        saved = call(collection + ':get', token=root, query={'filterByTk': key})
        if str(saved.get(field)) != value:
            raise ValueError('Unexpected stored synthetic meal coverage reference')

    department = create('departments', 'selected')
    child_department = create('departments', 'child', parentId=department)
    preserved('departments', child_department, 'parentId', department)
    unrelated_department = create('departments', 'unrelated')
    standard = create('schoolMealKinds', 'neutral fixture kind A', code='ci-soc-meal-a')
    second = create('schoolMealKinds', 'neutral fixture kind B', code='ci-soc-meal-b')
    first_person, second_person, leaving_person = (
        create('schoolPeople', 'одноимённая синтетическая карточка') for _ in range(3)
    )
    if len({first_person, second_person, leaving_person}) != 3:
        raise ValueError('Synthetic namesakes did not get distinct people IDs')

    def coverage(dep, person=first_person, *, kind=standard, start=START, end=END):
        fields = {name: value for name, value in (
            ('departmentId', dep), ('personId', person), ('mealKindId', kind),
            ('startsOn', start), ('endsBefore', end),
        ) if value is not None}
        key = create('schoolMealCoveragePeriods', 'neutral recorded period', **fields)
        for field, value in fields.items():
            if value == MISSING_ID:
                preserved('schoolMealCoveragePeriods', key, field, MISSING_ID)

    coverage(department)
    coverage(department, kind=second, start=DAY)
    coverage(department, second_person, start=DAY)
    coverage(department, leaving_person, end=DAY)
    coverage(child_department, leaving_person)
    coverage(unrelated_department, person=MISSING_ID, start=None)
    coverage(department, person=MISSING_ID, start=None, end='2027-12-30')  # definitely past
    coverage(department, kind=None, start='2028-02-03', end=None)  # definitely future at DAY

    # An independent eligibility fact cannot restore the exited person's
    # ended meal coverage or become a meal coverage fact itself.
    support_kind = create('schoolSupportKinds', 'neutral eligibility control', code='ci-soc-meal-unrelated')
    create('schoolEligibilityPeriods', 'neutral eligibility-only control', departmentId=department,
           personId=leaving_person, supportKindId=support_kind, startsOn=START, endsBefore=END)

    repeated = create('departments', 'two-records-same-kind')
    coverage(repeated)
    coverage(repeated, start=DAY)  # no implied uniqueness by person and kind
    partial = create('departments', 'qualified-and-dangling')
    coverage(partial)
    coverage(partial, second_person, kind=MISSING_ID)
    coverage(create('departments', 'historical-zero'), end='2028-01-01')
    coverage(create('departments', 'future-only'), start='2028-01-03')
    create('departments', 'absent-history')
    coverage(create('departments', 'partly-dated'), end=None)
    coverage(create('departments', 'missing-person'), person=None)
    coverage(create('departments', 'dangling-person'), person=MISSING_ID)
    coverage(create('departments', 'missing-kind'), kind=None)
    coverage(create('departments', 'dangling-kind'), kind=MISSING_ID)
    coverage(create('departments', 'unresolved-old-history'), kind=MISSING_ID, end='2028-01-01')

    # Unattributable facts can block every department on a possibly matching
    # date; test missing and dangling departments in separate later windows.
    coverage(MISSING_ID, start='2028-04-01', end='2028-05-01')
    coverage(None, start='2028-05-01', end='2028-06-01')


def verify_restored(pg, database, *, runner=subprocess.run):
    if not RESTORED.fullmatch(database):
        raise ValueError('SOC meal coverage requires the verified isolated restore')

    def department_id(label):
        # The caller uses only fixed synthetic fixture titles below.
        key = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c',
                 f"SELECT id FROM public.departments WHERE title='{PREFIX}{label}'").strip()
        if not re.fullmatch(rb'[1-9][0-9]{0,18}', key):
            raise ValueError('Unexpected synthetic meal coverage department')
        return key.decode('ascii')

    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='soc-meals-ci-', dir='/tmp') as stage:
        staging = Path(stage)
        staging.chmod(0o755)
        for filename in ('soc_meal_coverage_as_of.py', 'soc_meal_coverage_as_of.sql', 'pre_enrollment_as_of.py'):
            dest = staging / filename
            shutil.copyfile(scripts / filename, dest)
            dest.chmod(0o644)

        def check(label='selected', *, on=DAY, metrics=None, blockers=None, key=None):
            department = key if key is not None else department_id(label)
            command = ['runuser', '-u', 'postgres', '--', 'python3', str(staging / 'soc_meal_coverage_as_of.py'),
                       '--snapshot-db', database, '--department-id', department, '--observed-on', on]
            result = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
            if blockers:
                if (result.returncode, result.stdout, result.stderr) != (
                        1, '', f'SOC snapshot unavailable: {blockers}\n'):
                    raise ValueError('Unexpected SOC snapshot refusal for synthetic case: ' + label)
                return
            expected = {'basis': 'internal-soc-department-meal-coverage-as-of-v1',
                        'departmentId': department, 'observedOn': on, **metrics}
            if result.returncode or result.stderr or json.loads(result.stdout) != expected:
                raise ValueError('Unexpected SOC meal coverage aggregate on verified native restore')

        check(on='2028-01-01', metrics={'activeMealCoverageRecords': 2, 'distinctPeopleWithRecordedCoverage': 2})
        check(metrics=ACTIVE_METRICS)
        check('child', metrics={'activeMealCoverageRecords': 1, 'distinctPeopleWithRecordedCoverage': 1})
        check('two-records-same-kind', metrics={'activeMealCoverageRecords': 2, 'distinctPeopleWithRecordedCoverage': 1})
        check('qualified-and-dangling', blockers='unresolved_coverage_kind')
        check('historical-zero', metrics={metric: 0 for metric in ACTIVE_METRICS})
        for label in ('future-only', 'absent-history', 'unresolved-old-history'):
            check(label, blockers='missing_recorded_coverage_history')
        check('partly-dated', blockers='incomplete_coverage_period, missing_recorded_coverage_history')
        for label in ('missing-person', 'dangling-person'):
            check(label, blockers='missing_recorded_coverage_history, unresolved_coverage_person')
        for label in ('missing-kind', 'dangling-kind'):
            check(label, blockers='missing_recorded_coverage_history, unresolved_coverage_kind')
        for day in ('2028-04-02', '2028-05-02'):
            check('historical-zero', on=day, blockers='unresolved_coverage_department')
        check(key=MISSING_ID, blockers='missing_recorded_coverage_history, unknown_department')

    print('SOC: recorded meal coverage totals, distinct people, historical zero and refusals verified on native restore')
