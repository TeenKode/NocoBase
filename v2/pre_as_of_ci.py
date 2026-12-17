"""Synthetic PRE report setup and product CLI checks against a verified restore."""
import hashlib
import json
import os
import pwd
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


def verify_restored(pg, database, *, runner=subprocess.run, project_workbook=False):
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
        for filename in ('pre_enrollment_as_of.py', 'pre_enrollment_as_of.sql', 'pre_observation.py'):
            source = scripts / filename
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
        observation_scopes = {kind: lookup(f"""SELECT id FROM public."schoolReportingScopes"
                                                      WHERE code='{PREFIX}{kind}'""")
                              for kind in ('valid', 'zero', 'missing-history')}
        projection = verify_private_observation(staging, database, year, observation_scopes, runner,
                                                project_workbook=project_workbook)
    print('PRE: exact-date internal aggregates, transfer, zero and refusals verified on read-only native restore')
    return projection


def verify_private_observation(staging, database, year, scopes, runner, *, project_workbook=False):
    # Stage public code as above. Only the already authorized restore operator
    # may access even this synthetic observation receipt.
    private = staging / 'observations'
    private.mkdir(mode=0o700)
    actor = pwd.getpwnam('postgres') if os.geteuid() == 0 else pwd.getpwuid(os.geteuid())
    os.chown(private, actor.pw_uid, actor.pw_gid)
    program = staging / 'pre_observation.py'
    receipt = private / 'original.json'

    def check(action, path, *, scope='valid', on=DAY, status=None, refusal=None, projection=False):
        target = [str(staging / 'pre_workbook_ci.py')] if projection else [str(program), action]
        command = ['runuser', '-u', 'postgres', '--', 'python3', *target,
                   '--receipt', str(path), '--snapshot-db', database, '--scope-id', scopes[scope],
                   '--year-id', year, '--observed-on', on]
        result = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
        if refusal:
            if (result.returncode, result.stdout, result.stderr) != (
                    1, '', f'PRE observation unavailable: {refusal}\n'):
                raise ValueError('Expected private PRE receipt refusal: ' + refusal)
        elif projection:
            if result.returncode or result.stderr:
                raise ValueError('Qualified synthetic PRE receipt did not project')
            return json.loads(result.stdout)
        elif result.returncode or result.stderr or json.loads(result.stdout) != {
                'status': status, 'sourceIdentityVerified': False}:
            raise ValueError('Unexpected private PRE receipt result on verified restore')

    check('capture', receipt, status='receipt_created')
    capture_bytes = receipt.read_bytes()
    observation = json.loads(capture_bytes)
    public_query_sha = hashlib.sha256((staging / 'pre_enrollment_as_of.sql').read_bytes()).hexdigest()
    if (receipt.stat().st_mode & 0o7777 != 0o600
            or observation.keys() != {'format', 'basis', 'capturedAtUtc', 'publicQuerySha256', 'observation'}
            or observation['publicQuerySha256'] != public_query_sha
            or observation['observation'] != {
                'scopeId': scopes['valid'], 'academicYearId': year, 'observedOn': DAY, 'activeDepartments': 1,
                'activeEnrollmentPeriods': 2, 'distinctEnrolledPeople': 2, 'groupsWithActiveEnrollments': 2,
                'scopedGroups': 2, 'scopedGroupsWithDatedHistory': 2}):
        raise ValueError('Incorrect private PRE receipt contents or permissions')

    check('verify', receipt, status='aggregate_match')
    check('capture', receipt, refusal='receipt_exists')
    check('verify', receipt, on='2026-12-30', refusal='observation_context_mismatch')

    # Same eligible scope and headcount as the authentic test receipt, but one
    # occupied group instead of two. This exercises all counters, not just people.
    observation['observation']['groupsWithActiveEnrollments'] = 1
    altered = private / 'altered.json'
    altered.write_text(json.dumps(observation), encoding='utf-8')
    altered.chmod(0o600)
    os.chown(altered, actor.pw_uid, actor.pw_gid)
    check('verify', altered, refusal='aggregate_mismatch')
    zero = private / 'zero.json'
    check('capture', zero, scope='zero', status='receipt_created')
    known_zero = json.loads(zero.read_bytes())['observation']
    if known_zero['distinctEnrolledPeople'] != 0 or known_zero['scopedGroupsWithDatedHistory'] != 1:
        raise ValueError('PRE receipt confused a qualified zero with absent evidence')
    check('verify', zero, scope='zero', status='aggregate_match')
    check('capture', private / 'missing.json', scope='missing-history', refusal='missing_scoped_group_history')
    if receipt.read_bytes() != capture_bytes or {path.name for path in private.iterdir()} != {
            receipt.name, altered.name, zero.name}:
        raise ValueError('PRE receipt replay or refusal modified published evidence')
    print('PRE: private observation captured and aggregate replayed on verified restore; no-clobber and refusals proved')
    if not project_workbook:
        return None

    from pre_workbook_ci import checked_rows
    from report_snapshot_ci import PREVIOUS_PRE_SHA256, receipt_file_state
    projector = staging / 'pre_workbook_ci.py'
    shutil.copyfile(Path(__file__).with_name(projector.name), projector)
    projector.chmod(0o644)

    def fixture(name, raw):
        path = private / name
        path.write_bytes(raw)
        path.chmod(0o600)
        os.chown(path, actor.pw_uid, actor.pw_gid)
        return path

    original = json.loads(capture_bytes)
    old = fixture('older-query.json', json.dumps(dict(original, publicQuerySha256=PREVIOUS_PRE_SHA256)).encode())
    unqualified = fixture('missing-history-receipt.json', json.dumps(dict(
        original, observation=dict(original['observation'], scopeId=scopes['missing-history']))).encode())
    invalid = fixture('invalid.json', b'{"format":"invalid","format":"duplicate"}')
    before = {path: receipt_file_state(path) for path in private.iterdir()}
    check('verify', invalid, projection=True, refusal='invalid_receipt')
    check('verify', old, projection=True, refusal='query_version_mismatch')
    check('verify', altered, projection=True, refusal='aggregate_mismatch')
    check('verify', receipt, projection=True, on='2026-12-30', refusal='observation_context_mismatch')
    check('verify', unqualified, projection=True, scope='missing-history', refusal='missing_scoped_group_history')
    rows = checked_rows([check('verify', receipt, projection=True),
                         check('verify', zero, scope='zero', projection=True)])
    if before != {path: receipt_file_state(path) for path in private.iterdir()}:
        raise ValueError('Synthetic workbook projection changed existing private receipts')
    print('PRE XLSX: missing history, old query, mismatch, wrong coordinates and invalid receipt emitted no projection', flush=True)
    return rows
