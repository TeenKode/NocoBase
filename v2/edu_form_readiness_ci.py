"""Synthetic native form evidence and class/date checks on a verified restore."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from edu_class_ci import OTHER_YEAR, YEAR
from period_restore_ci import RESTORED


PREFIX = 'CI EDU forms: '
DAY = '2027-02-15'
START, END = '2026-09-01', '2027-09-01'
MISSING = '9223372036854775807'
ACTIVE_METRICS = {'activeEnrolledPeople': 4, 'withOneConfirmedFormKind': 1, 'withNoCurrentRecordedForm': 1,
                  'withMultipleConfirmedFormKinds': 1, 'withUnresolvedFormFacts': 1}


def seed(call, root):
    def create(collection, title, **fields):
        row = call(collection + ':create', token=root, values={'title': PREFIX + title, **fields},
                   expected=(200, 201))
        return str(row['id'])

    def preserve_references(collection, key, fields):
        deliberately_dangling = [name for name, value in fields.items() if value == MISSING]
        if deliberately_dangling:
            row = call(collection + ':get', token=root, query={'filterByTk': key})
            if any(str(row.get(name)) != MISSING for name in deliberately_dangling):
                raise ValueError('Synthetic EDU form fixture lost an exact dangling reference')

    years = call('schoolAcademicYears:list', token=root, query={'filter': json.dumps({'title': YEAR})})
    if len(years) != 1:
        raise ValueError('Missing synthetic EDU form fixture year')
    year = str(years[0]['id'])

    def classroom(label):
        return create('schoolClasses', label, yearId=year)

    def person():
        return create('schoolPeople', 'одноимённая синтетическая карточка')

    def enrollment(cls, resident, *, start=START, end=END):
        fields = {name: value for name, value in (
            ('classGroupId', cls), ('personId', resident), ('startsOn', start), ('endsBefore', end),
        ) if value is not None}
        record = create('schoolEnrollments', 'synthetic enrollment', **fields)
        preserve_references('schoolEnrollments', record, fields)
        return record

    first_kind = create('schoolEducationFormKinds', 'neutral same-name fixture kind', code='ci-edu-form-evidence-a')
    second_kind = create('schoolEducationFormKinds', 'neutral same-name fixture kind', code='ci-edu-form-evidence-b')
    if first_kind == second_kind:
        raise ValueError('Synthetic namesake form kinds did not get distinct IDs')

    def form(parent, kind=first_kind, *, start=START, end=END):
        fields = {name: value for name, value in (
            ('enrollmentId', parent), ('formKindId', kind), ('startsOn', start), ('endsBefore', end),
        ) if value is not None}
        record = create('schoolEducationArrangements', 'synthetic recorded form', **fields)
        preserve_references('schoolEducationArrangements', record, fields)

    selected, other = classroom('selected'), classroom('other')
    one, no_current, multiple, uncertain = (person() for _ in range(4))
    if len({one, no_current, multiple, uncertain}) != 4:
        raise ValueError('Same-name synthetic EDU form people lost distinct IDs')

    exact_one = enrollment(selected, one)
    form(exact_one)  # exact equal bounds satisfy containment
    form(exact_one, start=DAY)  # a duplicate kind is still one kind

    previous = enrollment(selected, no_current, end=DAY)
    form(previous, end=DAY)
    form(previous, second_kind, start=DAY, end='2027-03-01')  # stale, known ended parent
    enrollment(selected, no_current, start=DAY)  # no evidence may transfer to this record
    concurrent_other = enrollment(other, no_current, start=DAY)
    form(concurrent_other, start=DAY)  # same person, exact other class, no fallback

    exact_multiple = enrollment(selected, multiple)
    form(exact_multiple)
    form(exact_multiple, second_kind, start=DAY)
    exact_uncertain = enrollment(selected, uncertain)
    form(exact_uncertain)
    form(exact_uncertain, second_kind)
    form(exact_uncertain, MISSING)  # unresolved takes priority over two known kinds

    enrollment(classroom('historical-zero'), person(), end='2027-01-01')
    classroom('no-history')
    enrollment(classroom('future-only'), person(), start='2027-03-01')
    enrollment(classroom('previous-year-only'), person(), start='2025-09-01', end=START)
    form(enrollment(classroom('before-parent-start'), person(), start='2027-01-01'))
    form(enrollment(classroom('after-parent-end'), person(), end='2027-06-01'))
    partial = enrollment(classroom('incomplete-form'), person())
    form(partial)
    form(partial, second_kind, end=None)
    form(enrollment(classroom('missing-kind'), person()), None)
    enrollment(classroom('incomplete-enrollment'), person(), end=None)
    enrollment(classroom('dangling-person'), MISSING)
    double_class, double_person = classroom('duplicate-enrollment'), person()
    enrollment(double_class, double_person)
    form(enrollment(double_class, double_person, start=DAY))

    # Orphans can poison any class if possibly current. Keep these periods
    # away from the known May/June unknown-class fixtures and the positive day.
    form(None, start=None, end='2027-01-31')  # definite past, not an orphan blocker in February
    form(MISSING, start='2027-07-01', end='2027-07-15')
    form(None, start='2027-07-15', end='2027-08-01')


def verify_restored(pg, database, *, runner=subprocess.run):
    if not RESTORED.fullmatch(database):
        raise ValueError('EDU form readiness requires the verified isolated restore')

    def lookup(sql):
        key = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c', sql).strip()
        if not re.fullmatch(rb'[1-9][0-9]{0,18}', key):
            raise ValueError('Unexpected synthetic EDU form fixture ID')
        return key.decode('ascii')

    year = lookup(f"""SELECT id FROM public."schoolAcademicYears" WHERE title='{YEAR}'""")
    other_year = lookup(f"""SELECT id FROM public."schoolAcademicYears" WHERE title='{OTHER_YEAR}'""")
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='edu-forms-ci-', dir='/tmp') as stage:
        staging = Path(stage)
        staging.chmod(0o755)
        for filename in ('edu_form_readiness_as_of.py', 'edu_form_readiness_as_of.sql', 'pre_enrollment_as_of.py'):
            dest = staging / filename
            shutil.copyfile(scripts / filename, dest)
            dest.chmod(0o644)

        def check(label='selected', *, on=DAY, year_id=year, metrics=None, blockers=None, key=None):
            cls = key if key is not None else lookup(
                f"""SELECT id FROM public."schoolClasses" WHERE title='{PREFIX}{label}'""")
            command = ['runuser', '-u', 'postgres', '--', 'python3', str(staging / 'edu_form_readiness_as_of.py'),
                       '--snapshot-db', database, '--class-id', cls, '--year-id', year_id, '--observed-on', on]
            result = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
            if blockers:
                if (result.returncode, result.stdout, result.stderr) != (
                        1, '', f'EDU form readiness unavailable: {blockers}\n'):
                    raise ValueError('Unexpected EDU form readiness refusal for synthetic case: ' + label)
                return
            expected = {'basis': 'internal-edu-class-form-readiness-as-of-v1', 'classId': cls,
                        'academicYearId': year_id, 'observedOn': on, **metrics}
            if result.returncode or result.stderr or json.loads(result.stdout) != expected:
                raise ValueError('Unexpected EDU form readiness aggregate on verified native restore: ' + label)

        check(on='2027-02-14', metrics=ACTIVE_METRICS | {'withOneConfirmedFormKind': 3,
              'withNoCurrentRecordedForm': 0, 'withMultipleConfirmedFormKinds': 0})
        check(metrics=ACTIVE_METRICS)
        empty = {key: 0 for key in ACTIVE_METRICS}
        check('historical-zero', metrics=empty)
        for label in ('no-history', 'future-only', 'previous-year-only'):
            check(label, blockers='missing_selected_class_history')
        for label in ('before-parent-start', 'after-parent-end', 'incomplete-form', 'missing-kind'):
            check(label, metrics=empty | {'activeEnrolledPeople': 1, 'withUnresolvedFormFacts': 1})
        check('duplicate-enrollment', blockers='ambiguous_selected_class_enrollment')
        check('incomplete-enrollment', blockers='incomplete_enrollment_period, missing_selected_class_history')
        check('dangling-person', blockers='missing_selected_class_history, unresolved_enrollment_person')
        check(year_id=other_year, blockers='class_not_in_academic_year')
        check(key=MISSING, blockers='class_not_in_academic_year, missing_selected_class_history')
        check(on=END, blockers='missing_selected_class_history, unverified_academic_year')
        for on in ('2027-05-02', '2027-06-02'):
            check(on=on, blockers='unresolved_enrollment_class')
        for on in ('2027-07-02', '2027-07-15'):
            check(on=on, blockers='unresolved_arrangement_enrollment')
        check(on='2027-08-01', metrics=ACTIVE_METRICS)

    print('EDU: class form readiness partitions, exact links, historical zero and refusals verified on native restore')
