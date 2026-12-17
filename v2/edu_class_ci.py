"""Synthetic class composition cases on the verified native PostgreSQL restore."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from period_restore_ci import RESTORED
from pre_as_of_ci import YEAR


PREFIX = 'CI EDU: '
OTHER_YEAR = PREFIX + 'other academic year'
MISSING = '9223372036854775807'
DATES = ('2026-09-01', '2027-09-01')


def seed(call, root):
    def create(collection, title, **fields):
        row = call(collection + ':create', token=root, values={'title': title, **fields}, expected=(200, 201))
        return str(row['id'])

    years = call('schoolAcademicYears:list', token=root, query={'filter': json.dumps({'title': YEAR})})
    if len(years) != 1:
        raise ValueError('Missing synthetic EDU academic year')
    year = str(years[0]['id'])
    create('schoolAcademicYears', OTHER_YEAR, startsOn=DATES[0], endsBefore=DATES[1])

    def group(label):
        return create('schoolClasses', PREFIX + label, yearId=year)

    def person():
        return create('schoolPeople', PREFIX + 'одноимённый синтетический ученик')

    def period(group_id, person_id, start=DATES[0], end=DATES[1]):
        fields = {'personId': person_id}
        if group_id is not None:
            fields['classGroupId'] = group_id
        if start is not None:
            fields['startsOn'] = start
        if end is not None:
            fields['endsBefore'] = end
        key = create('schoolEnrollments', PREFIX + 'synthetic enrollment', **fields)
        if MISSING in (group_id, person_id):
            # Check the raw bigint survived native serialization instead of
            # silently becoming null or a rounded JavaScript number.
            saved = call('schoolEnrollments:get', token=root, query={'filterByTk': key})
            field = 'classGroupId' if group_id == MISSING else 'personId'
            if str(saved.get(field)) != MISSING:
                raise ValueError('Missing deliberately dangling native EDU fixture reference')

    selected, other = group('selected'), group('other')
    a, b, c, transient = (person() for _ in range(4))
    if len({a, b, c, transient}) != 4:
        raise ValueError('Same-name native EDU records lost distinct identities')

    # Same headcount, different people across the exclusive transfer boundary.
    period(selected, a, end='2027-01-11')
    period(other, a, start='2027-01-11')
    period(other, c, end='2027-01-11')
    period(selected, c, start='2027-01-11')
    # Known concurrent outside-class membership does not affect this report.
    period(other, c, start='2027-01-11', end='2027-01-14')
    # B is present on Jan 10, 11, and 13, but not Jan 12. A transient pupil
    # is present on Jan 12 only. Endpoint counts make neither an event claim.
    period(selected, b, end='2027-01-11')
    period(selected, b, start='2027-01-11', end='2027-01-12')
    period(selected, b, start='2027-01-13')
    period(selected, transient, start='2027-01-12', end='2027-01-13')
    period(selected, b, start=None, end='2027-01-10')  # demonstrably inactive on Jan 10 and later

    period(group('zero'), person(), start='2027-02-01')
    group('no-history')
    period(group('previous-year-only'), person(), start='2025-09-01', end='2026-09-01')
    period(group('unknown-date'), person(), end=None)
    period(group('unknown-person'), MISSING)
    overlap, same = group('overlap'), person()
    period(overlap, same)
    period(overlap, same, start='2027-01-10', end='2027-02-01')

    # Keep potentially unattributable facts in disjoint later windows so
    # earlier cases can explicitly prove that an inactive defect is ignored.
    period(MISSING, person(), start='2027-05-01', end='2027-06-01')
    period(None, person(), start='2027-06-01', end='2027-07-01')


def verify_restored(pg, database, *, runner=subprocess.run):
    if not RESTORED.fullmatch(database):
        raise ValueError('EDU class comparison requires the verified isolated restore')

    def lookup(sql):
        value = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c', sql).strip()
        if not re.fullmatch(rb'[1-9][0-9]{0,18}', value):
            raise ValueError('Unexpected synthetic EDU identifier')
        return value.decode('ascii')

    year = lookup(f"""SELECT id FROM public."schoolAcademicYears" WHERE title='{YEAR}'""")
    other_year = lookup(f"""SELECT id FROM public."schoolAcademicYears" WHERE title='{OTHER_YEAR}'""")
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='edu-endpoints-ci-', dir='/tmp') as staging:
        staging = Path(staging)
        staging.chmod(0o755)
        for filename in ('edu_class_endpoints.py', 'edu_class_endpoints.sql', 'pre_enrollment_as_of.py'):
            dest = staging / filename
            shutil.copyfile(scripts / filename, dest)
            dest.chmod(0o644)

        def check(label, *, first='2027-01-10', second='2027-01-11', year_id=year, metrics=None, blocker=None):
            class_id = lookup(f"""SELECT id FROM public."schoolClasses" WHERE title='{PREFIX}{label}'""")
            command = ['runuser', '-u', 'postgres', '--', 'python3', str(staging / 'edu_class_endpoints.py'),
                       '--snapshot-db', database, '--class-id', class_id, '--year-id', year_id,
                       '--first-date', first, '--second-date', second]
            response = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
            if blocker:
                if (response.returncode, response.stdout, response.stderr) != (
                        1, '', f'EDU snapshot unavailable: {blocker}\n'):
                    raise ValueError('Expected EDU class comparison refusal: ' + blocker)
                return
            expected = {'basis': 'internal-edu-class-endpoints-v1', 'classId': class_id,
                        'academicYearId': year_id, 'firstDate': first, 'secondDate': second, **metrics}
            if response.returncode or response.stderr or json.loads(response.stdout) != expected:
                raise ValueError('Unexpected EDU aggregate on verified native restore')

        replacement = {'first': 2, 'second': 2, 'both': 1, 'onlyFirst': 1, 'onlySecond': 1}
        unchanged = {'first': 2, 'second': 2, 'both': 2, 'onlyFirst': 0, 'onlySecond': 0}
        check('selected', metrics=replacement)
        check('selected', first='2027-01-11', second='2027-01-12', metrics=replacement)
        check('selected', first='2027-01-11', second='2027-01-13', metrics=unchanged)
        check('zero', metrics={name: 0 for name in replacement})
        check('selected', year_id=other_year, blocker='class_not_in_academic_year')
        check('selected', second='2027-09-01', blocker='missing_selected_class_history, unverified_academic_year')
        check('selected', first='2027-05-02', second='2027-05-03', blocker='unresolved_enrollment_class')
        check('selected', first='2027-06-02', second='2027-06-03', blocker='unresolved_enrollment_class')
        for label, blocker in [
            ('no-history', 'missing_selected_class_history'),
            ('previous-year-only', 'missing_selected_class_history'),
            ('unknown-date', 'incomplete_enrollment_period, missing_selected_class_history'),
            ('unknown-person', 'missing_selected_class_history, unresolved_enrollment_person'),
            ('overlap', 'ambiguous_selected_class_enrollment'),
        ]:
            check(label, blocker=blocker)

    print('EDU: class endpoint sets, equal-count substitution, known zero and refusals verified on read-only native restore')
