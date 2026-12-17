"""Synthetic PRE report setup and product CLI checks against a verified restore."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from period_restore_ci import RESTORED


YEAR = 'Синтетический учебный год CORE'
DATES = {'startsOn': '2026-09-01', 'endsBefore': '2027-09-01'}
PREFIX = 'ci-pre-asof-'
DAY = '2026-12-31'
MISSING_ID = '9223372036854775807'


def seed(call, root, scope_link):
    def create(collection, title, **fields):
        row = call(collection + ':create', token=root, values={'title': title, **fields}, expected=(200, 201))
        return str(row['id'])

    years = call('schoolAcademicYears:list', token=root, query={'filter': json.dumps({'title': YEAR})})
    if len(years) != 1:
        raise ValueError('Missing synthetic academic year')
    year = str(years[0]['id'])
    department = str(scope_link['departmentId'])

    def scope(kind, member=None, **bounds):
        result = create('schoolReportingScopes', 'Вымышленный периметр PRE ' + kind, code=PREFIX + kind)
        if member is not None:
            link = create('schoolScopeDepartments', 'Вымышленное подразделение в периметре',
                          scopeId=result, departmentId=member, **(bounds or DATES))
            if member == MISSING_ID:
                row = call('schoolScopeDepartments:get', token=root, query={'filterByTk': link})
                if str(row.get('departmentId')) != MISSING_ID:
                    raise ValueError('Missing deliberately dangling native PRE fixture reference')
        return result

    def group(member):
        return create('schoolPreschoolGroups', 'Вымышленная группа PRE среза', yearId=year, departmentId=member)

    def person():
        return create('schoolPeople', 'СИНТЕТИКА PRE: не выводить в отчёт')

    def enrollment(group_id, person_id=None, **bounds):
        fields = {'groupId': group_id, **(bounds or DATES)}
        if person_id is not None:
            fields['personId'] = person_id
        create('schoolPreschoolEnrollments', 'Вымышленное зачисление PRE', **fields)

    scope('valid', department)
    # Child department is not implicitly part of its parent's perimeter.
    descendant = create('departments', 'Синтетическое дочернее подразделение PRE', parentId=department)
    outside_group = group(descendant)
    enrollment(outside_group, person())

    zero = create('departments', 'Вымышленное подразделение PRE без активных зачислений')
    scope('zero', zero)
    zero_group = group(zero)
    enrollment(zero_group, person(), startsOn='2027-01-01', endsBefore='2027-09-01')
    # An incomplete row with a certain end well before the observation day
    # can be excluded, but may not count as the required dated history.
    enrollment(zero_group, person(), endsBefore='2026-09-02')

    empty_history = create('departments', 'Вымышленное подразделение PRE с неполной историей')
    scope('missing-history', empty_history)
    enrollment(group(empty_history), person(), startsOn='2027-01-01', endsBefore='2027-09-01')
    enrollment(group(empty_history), person(), startsOn='2025-09-01', endsBefore='2026-09-01')

    no_groups = create('departments', 'Вымышленное подразделение PRE без реестра групп')
    missing_department = scope('missing-department-groups', department)
    create('schoolScopeDepartments', 'Вымышленное подразделение с неполным покрытием',
           scopeId=missing_department, departmentId=no_groups, **DATES)

    unknown_group_year = create('departments', 'Вымышленное подразделение PRE с неизвестным годом группы')
    scope('unknown-group-year', unknown_group_year)
    create('schoolPreschoolGroups', 'Вымышленная группа PRE с пропуском года', departmentId=unknown_group_year)

    overlap = create('departments', 'Вымышленное подразделение PRE с неоднозначностью')
    scope('overlap', overlap)
    child = person()
    enrollment(group(overlap), child)
    enrollment(outside_group, child)

    unknown_dates = create('departments', 'Вымышленное подразделение PRE с неизвестной датой')
    scope('unknown-dates', unknown_dates)
    enrollment(group(unknown_dates), person(), startsOn='2026-09-01')

    unknown_person = create('departments', 'Вымышленное подразделение PRE с неподтверждённым человеком')
    scope('unknown-person', unknown_person)
    enrollment(group(unknown_person))

    scope('unknown-scope-date', department, endsBefore='2027-09-01')
    duplicate = scope('duplicate-department', department)
    create('schoolScopeDepartments', 'Вымышленная повторная связь PRE',
           scopeId=duplicate, departmentId=department, **DATES)
    scope('empty')
    scope('dangling-department', MISSING_ID)
    site_only = scope('site-only')
    site = create('schoolSites', 'Вымышленная площадка PRE', departmentId=department, published=False)
    create('schoolScopeSites', 'Вымышленная площадка периметра PRE',
           scopeId=site_only, siteId=site, **DATES)
    historical_site = scope('historical-site', department)
    create('schoolScopeSites', 'Вымышленная прежняя площадка периметра PRE',
           scopeId=historical_site, siteId=site, startsOn='2026-09-01', endsBefore=DAY)


def verify_restored(pg, database, *, runner=subprocess.run):
    if not RESTORED.fullmatch(database):
        raise ValueError('PRE aggregate test requires a verified isolated restore')

    def lookup(sql):
        value = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c', sql).strip()
        if not re.fullmatch(rb'[1-9][0-9]{0,18}', value):
            raise ValueError('Unexpected PRE fixture identifier')
        return value.decode('ascii')

    year = lookup(f"""SELECT id FROM public."schoolAcademicYears" WHERE title='{YEAR}'""")
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    # The repo may be under a private runner home. Stage only the public
    # product code, not credentials, SQL responses, or the disposable DB.
    with tempfile.TemporaryDirectory(prefix='pre-asof-ci-', dir='/tmp') as staging:
        staging = Path(staging)
        staging.chmod(0o755)
        for kind in ('py', 'sql'):
            source = scripts / f'pre_enrollment_as_of.{kind}'
            dest = staging / source.name
            shutil.copyfile(source, dest)
            dest.chmod(0o644)
        program = staging / 'pre_enrollment_as_of.py'

        def check(scope_code, *, on=DAY, records=None, groups=None, scoped=2, blocker=None,
                  scope_id=None, year_id=year):
            if scope_id is None:
                scope_id = lookup(f"""SELECT id FROM public."schoolReportingScopes" WHERE code='{scope_code}'""")
            command = ['runuser', '-u', 'postgres', '--', 'python3', str(program),
                       '--snapshot-db', database, '--scope-id', scope_id, '--year-id', year_id,
                       '--observed-on', on]
            result = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
            if blocker:
                if result.returncode != 1 or result.stdout or blocker not in result.stderr:
                    raise ValueError('PRE snapshot did not refuse synthetic case: ' + blocker)
                return
            expected = {'basis': 'internal-pre-department-as-of-v1', 'scopeId': scope_id,
                        'academicYearId': year_id, 'observedOn': on, 'activeEnrollmentPeriods': records,
                        'distinctEnrolledPeople': records, 'groupsWithActiveEnrollments': groups,
                        'activeDepartments': 1, 'scopedGroups': scoped, 'scopedGroupsWithDatedHistory': scoped}
            if result.returncode or result.stderr or json.loads(result.stdout) != expected:
                raise ValueError('Unexpected PRE aggregate on verified native restore')

        check(PREFIX + 'valid', on='2026-12-30', records=2, groups=1)
        check(PREFIX + 'valid', records=2, groups=2)
        check(PREFIX + 'historical-site', records=2, groups=2)
        check(PREFIX + 'zero', records=0, groups=0, scoped=1)
        check(PREFIX + 'valid', on='2027-09-01', blocker='unverified_academic_year')
        check(PREFIX + 'valid', year_id=MISSING_ID, blocker='unverified_academic_year')
        check(None, scope_id=MISSING_ID, blocker='unknown_scope')
        for code, blocker in [
            ('cf-scope', 'site_perimeter_not_supported'),
            (PREFIX + 'site-only', 'site_perimeter_not_supported'),
            (PREFIX + 'unknown-dates', 'incomplete_enrollment_period'),
            (PREFIX + 'unknown-person', 'unresolved_enrollment_person'),
            (PREFIX + 'overlap', 'ambiguous_enrollment'),
            (PREFIX + 'unknown-scope-date', 'incomplete_department_perimeter'),
            (PREFIX + 'duplicate-department', 'overlapping_department_links'),
            (PREFIX + 'dangling-department', 'incomplete_department_perimeter'),
            (PREFIX + 'empty', 'no_active_departments'),
            (PREFIX + 'missing-history', 'missing_scoped_group_history'),
            (PREFIX + 'missing-department-groups', 'missing_scoped_department_groups'),
            (PREFIX + 'unknown-group-year', 'unresolved_group_attribution'),
        ]:
            check(code, blocker=blocker)
    print('PRE: exact-date internal aggregates, transfer, zero and refusals verified on read-only native restore')
