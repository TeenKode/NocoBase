"""Native synthetic transfer procedure and fixed EDU readers on its verified restore."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from period_restore_ci import RESTORED
from pre_as_of_ci import YEAR


PEOPLE = 'schoolPeople'
CLASSES = 'schoolClasses'
ENROLLMENTS = 'schoolEnrollments'
FORMS = 'schoolEducationArrangements'
KINDS = 'schoolEducationFormKinds'
YEARS = 'schoolAcademicYears'
PREFIX = 'CI EDU operator: '
START, END = '2026-09-01', '2027-09-01'
BEFORE, TRANSFER, AFTER = '2027-03-09', '2027-03-10', '2027-03-11'
HISTORY_END = '2027-01-15'
MAX_ID = '9223372036854775807'


def record_id(value):
    if type(value) not in (int, str):
        raise ValueError('Unexpected native transfer fixture ID')
    text = str(value)
    if not re.fullmatch(r'[1-9][0-9]{0,18}', text) or (len(text) == len(MAX_ID) and text > MAX_ID):
        raise ValueError('Unexpected native transfer fixture ID')
    return text


def read_record(call, root, collection, key):
    row = call(collection + ':get', token=root, query={'filterByTk': record_id(key)})
    if not isinstance(row, dict) or record_id(row.get('id')) != record_id(key):
        raise ValueError('Native transfer readback did not confirm the exact row')
    return row


def complete_matches(call, root, collection, filters):
    """Small bounded fixture query. Missing or truncated pagination is not evidence."""
    response = call(collection + ':list', token=root, query={'filter': json.dumps(filters),
                    'sort': 'id', 'page': 1, 'pageSize': 2}, with_payload=True)
    if not isinstance(response, dict):
        raise ValueError('Missing native transfer pagination evidence')
    rows, meta = response.get('data'), response.get('meta')
    if (not isinstance(rows, list) or not isinstance(meta, dict)
            or any(type(meta.get(key)) is not int for key in ('page', 'pageSize', 'count', 'totalPage'))
            or meta['page'] != 1 or meta['pageSize'] != 2
            or not 0 <= meta['count'] <= 2 or meta['count'] != len(rows)
            or meta['totalPage'] != (meta['count'] + 1) // 2):
        raise ValueError('Native transfer selection is unverified or truncated')
    keys = set()
    for row in rows:
        if not isinstance(row, dict) or any(record_id(row.get(field)) != expected for field, expected in filters.items()):
            raise ValueError('Native transfer selection did not respect the exact links')
        keys.add(record_id(row.get('id')))
    if len(keys) != len(rows):
        raise ValueError('Duplicate native transfer result')
    return rows


def require_fields(row, expected):
    if any((record_id(row.get(key)) if key.endswith('Id') else row.get(key)) != value
           for key, value in expected.items()):
        raise ValueError('Native transfer readback differs from the expected links or dates')


def recover_created_enrollment(call, root, person, destination, expected_fields):
    # The caller is the synthetic rehearsal after discarding the result of
    # one successful create. Never issue a write here, even on an empty list.
    rows = complete_matches(call, root, ENROLLMENTS, {'personId': person, 'classGroupId': destination})
    if len(rows) != 1:
        raise ValueError('Cannot identify exactly one committed synthetic enrollment; stop without retry')
    key = record_id(rows[0].get('id'))
    require_fields(rows[0], expected_fields)
    require_fields(read_record(call, root, ENROLLMENTS, key), expected_fields)
    return key


def exercise(call, root):
    """Run native actions only in the existing disposable school API smoke."""
    def create(collection, label, **fields):
        row = call(collection + ':create', token=root, values={'title': PREFIX + label, **fields},
                   expected=(200, 201))
        if not isinstance(row, dict):
            raise ValueError('Missing native transfer create identity')
        key = record_id(row.get('id'))
        require_fields(read_record(call, root, collection, key), {'title': PREFIX + label, **fields})
        return key

    years = call(YEARS + ':list', token=root, query={'filter': json.dumps({'title': YEAR})})
    if not isinstance(years, list) or len(years) != 1:
        raise ValueError('Missing shared synthetic academic year')
    year = record_id(years[0].get('id'))
    require_fields(read_record(call, root, YEARS, year), {'startsOn': START, 'endsBefore': END})

    old_kind = create(KINDS, 'first form kind', code='ci-operator-transfer-first-kind')
    new_kind = create(KINDS, 'second form kind', code='ci-operator-transfer-next-kind')
    if old_kind == new_kind:
        raise ValueError('Expected distinct synthetic transfer form kinds')

    def class_id(label):
        return create(CLASSES, label, yearId=year)

    def enrollment(label, person, cls, start=START, end=END):
        return create(ENROLLMENTS, label, personId=person, classGroupId=cls, startsOn=start, endsBefore=end)

    def form(label, enroll, kind, start=START, end=END):
        return create(FORMS, label, enrollmentId=enroll, formKindId=kind, startsOn=start, endsBefore=end)

    def snapshot(subjects):
        return {item: read_record(call, root, *item) for item in subjects}

    def assert_snapshot(before):
        if before != snapshot(before):
            raise ValueError('Synthetic transfer changed an unrelated observed row')

    def close(collection, key, before):
        call(collection + ':update', token=root, query={'filterByTk': key}, values={'endsBefore': TRANSFER})
        after = read_record(call, root, collection, key)
        def stable(row):
            return {field: value for field, value in row.items() if field not in ('updatedAt', 'updatedById')}
        if stable(after) != stable(before) | {'endsBefore': TRANSFER}:
            raise ValueError('Native transfer close did not preserve the other observed fields')
        return after

    # A well-bounded enrollment of a distinct synthetic namesake is the
    # destination class's affirmative history at BEFORE, not a current member.
    origin, destination = class_id('source class'), class_id('destination class')
    person = create(PEOPLE, 'same-name person')
    historic_person = create(PEOPLE, 'same-name person')
    if origin == destination or person == historic_person:
        raise ValueError('Synthetic transfer fixture identities are not distinct')
    historical = enrollment('history enrollment', historic_person, destination, end=HISTORY_END)
    historical_form = form('history form', historical, old_kind, end=HISTORY_END)
    old = enrollment('old enrollment', person, origin)
    old_form = form('old form', old, old_kind)
    untouched = snapshot(((YEARS, year), (CLASSES, origin), (CLASSES, destination), (PEOPLE, person),
                          (PEOPLE, historic_person), (KINDS, old_kind), (KINDS, new_kind),
                          (ENROLLMENTS, historical), (FORMS, historical_form)))
    old_before, form_before = read_record(call, root, ENROLLMENTS, old), read_record(call, root, FORMS, old_form)
    require_fields(old_before, {'personId': person, 'classGroupId': origin, 'startsOn': START, 'endsBefore': END})
    require_fields(form_before, {'enrollmentId': old, 'formKindId': old_kind, 'startsOn': START, 'endsBefore': END})
    target = {'personId': person, 'classGroupId': destination}
    if complete_matches(call, root, ENROLLMENTS, target):
        raise ValueError('Destination already has enrollment evidence for the transfer person')
    first_close = close(FORMS, old_form, form_before)
    if read_record(call, root, ENROLLMENTS, old) != old_before:
        raise ValueError('Closing a form changed the parent enrollment')
    second_close = close(ENROLLMENTS, old, old_before)
    if read_record(call, root, FORMS, old_form) != first_close:
        raise ValueError('Closing the enrollment changed the already closed form')

    new_fields = {'title': PREFIX + 'new enrollment', **target, 'startsOn': TRANSFER, 'endsBefore': END}
    # Model losing the create response after the API actually accepted the
    # write. The returned ID is deliberately not consumed. The rehearsal
    # recovers from readback only, with no repeat POST or inferred form.
    call(ENROLLMENTS + ':create', token=root, values=new_fields, expected=(200, 201))
    new = recover_created_enrollment(call, root, person, destination, new_fields)
    if new == old or new == historical:
        raise ValueError('Transfer reused the old or control enrollment ID')
    if complete_matches(call, root, FORMS, {'enrollmentId': new}):
        raise ValueError('An old form unexpectedly carried to the new enrollment')
    new_before = read_record(call, root, ENROLLMENTS, new)
    new_form = form('new form', new, new_kind, start=AFTER)
    if new_form == old_form or new_form == historical_form:
        raise ValueError('Transfer reused the old or control form ID')
    stored = complete_matches(call, root, FORMS, {'enrollmentId': new})
    if len(stored) != 1 or record_id(stored[0].get('id')) != new_form:
        raise ValueError('Expected the one explicitly recorded new form')
    if (read_record(call, root, ENROLLMENTS, old) != second_close
            or read_record(call, root, FORMS, old_form) != first_close
            or read_record(call, root, ENROLLMENTS, new) != new_before):
        raise ValueError('Explicit form entry altered other transfer facts')
    assert_snapshot(untouched)

    # Leave a second real partial state in the same synthetic fixture after
    # the first native write, rather than implying a transaction or rollback.
    interrupted_origin = class_id('interrupted source')
    interrupted_destination = class_id('interrupted destination')
    interrupted_person = create(PEOPLE, 'interrupted person')
    interrupted = enrollment('interrupted enrollment', interrupted_person, interrupted_origin)
    interrupted_form = form('interrupted form', interrupted, old_kind)
    previous = read_record(call, root, ENROLLMENTS, interrupted)
    close(FORMS, interrupted_form, read_record(call, root, FORMS, interrupted_form))
    if (read_record(call, root, ENROLLMENTS, interrupted) != previous
            or complete_matches(call, root, ENROLLMENTS, {'personId': interrupted_person,
                                                          'classGroupId': interrupted_destination})):
        raise ValueError('Interrupted synthetic procedure did not retain the expected partial state')
    assert_snapshot(untouched)
    print('EDU operator fixture: native exact-link transfer, lost-result readback without replay, partial state preserved')


def verify_restored(pg, database, *, runner=subprocess.run):
    if not RESTORED.fullmatch(database):
        raise ValueError('EDU transfer requires the verified isolated restore')

    def lookup(table, title):
        raw = pg('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c',
                 f"""SELECT id FROM ONLY public."{table}" WHERE title='{title}'""").strip()
        return record_id(raw.decode('ascii'))

    year = lookup(YEARS, YEAR)
    classes = {label: lookup(CLASSES, PREFIX + label)
               for label in ('source class', 'destination class', 'interrupted source', 'interrupted destination')}
    script_root = Path(__file__).resolve().parents[1] / 'scripts'
    with tempfile.TemporaryDirectory(prefix='edu-transfer-ci-', dir='/tmp') as work:
        staging = Path(work)
        staging.chmod(0o755)
        for filename in ('pre_enrollment_as_of.py', 'edu_class_endpoints.py', 'edu_class_endpoints.sql',
                         'edu_form_readiness_as_of.py', 'edu_form_readiness_as_of.sql'):
            dest = staging / filename
            shutil.copyfile(script_root / filename, dest)
            dest.chmod(0o644)

        def check(label, script, parameters, expected, *, refusal=None):
            command = ['runuser', '-u', 'postgres', '--', 'python3', str(staging / script),
                       '--snapshot-db', database, '--class-id', classes[label], '--year-id', year, *parameters]
            result = runner(command, cwd=staging, capture_output=True, text=True, timeout=45)
            if refusal is not None:
                if (result.returncode, result.stdout, result.stderr) != (1, '', refusal):
                    raise ValueError('Unexpected refusal in synthetic transfer replay: ' + label)
            elif (result.returncode or result.stderr or json.loads(result.stdout) != expected | {
                    'classId': classes[label], 'academicYearId': year}):
                raise ValueError('Unexpected aggregate in synthetic transfer replay: ' + label)

        def endpoints(label, first, second, only_first, only_second, both):
            check(label, 'edu_class_endpoints.py', ['--first-date', first, '--second-date', second],
                  {'basis': 'internal-edu-class-endpoints-v1', 'firstDate': first, 'secondDate': second,
                   'first': only_first + both, 'second': only_second + both, 'both': both,
                   'onlyFirst': only_first, 'onlySecond': only_second})

        def readiness(label, day, *, one=0, missing=0, refused=False):
            check(label, 'edu_form_readiness_as_of.py', ['--observed-on', day],
                  {'basis': 'internal-edu-class-form-readiness-as-of-v1', 'observedOn': day,
                   'activeEnrolledPeople': one + missing, 'withOneConfirmedFormKind': one,
                   'withNoCurrentRecordedForm': missing, 'withMultipleConfirmedFormKinds': 0,
                   'withUnresolvedFormFacts': 0},
                  refusal='EDU form readiness unavailable: missing_selected_class_history\n' if refused else None)

        endpoints('source class', BEFORE, TRANSFER, 1, 0, 0)
        endpoints('source class', TRANSFER, AFTER, 0, 0, 0)
        endpoints('destination class', BEFORE, TRANSFER, 0, 1, 0)
        endpoints('destination class', TRANSFER, AFTER, 0, 0, 1)
        readiness('source class', BEFORE, one=1)
        readiness('source class', TRANSFER)
        readiness('source class', AFTER)
        readiness('destination class', BEFORE)
        readiness('destination class', TRANSFER, missing=1)
        readiness('destination class', AFTER, one=1)
        endpoints('interrupted source', BEFORE, TRANSFER, 0, 0, 1)
        readiness('interrupted source', BEFORE, one=1)
        readiness('interrupted source', TRANSFER, missing=1)
        readiness('interrupted destination', TRANSFER, refused=True)

    print('EDU operator fixture: dated enrollment and form checks, including the partial procedure, passed on one verified restore')
