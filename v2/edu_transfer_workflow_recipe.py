"""One fixed, synthetic stock workflow configuration; emits no HTTP requests."""
from dataclasses import dataclass, replace
from datetime import date
import json
import sys


REQUESTS = 'ciEduTransferRequests'
PEOPLE = 'schoolPeople'
CLASSES = 'schoolClasses'
YEARS = 'schoolAcademicYears'
KINDS = 'schoolEducationFormKinds'
ENROLLMENTS = 'schoolEnrollments'
FORMS = 'schoolEducationArrangements'
PREFIX = 'CI EDU 60'
START, YEAR_END = '2026-09-01', '2027-09-01'
CUT, BEFORE, AFTER = '2027-04-12', '2027-04-11', '2027-04-13'
HISTORY_END = '2027-02-01'
OLD_END, FORM_END = '2027-08-25', '2027-08-20'
ID_BASE = 9007199254762000


def synthetic_id(offset):
    return str(ID_BASE + offset)


YEAR, PERSON, NAMESAKE, BLOCKED_PERSON = map(synthetic_id, (0, 4, 5, 8))
SOURCE_CLASS, TARGET_CLASS, OTHER_CLASS = map(synthetic_id, (12, 13, 16))
BLOCKED_SOURCE, BLOCKED_TARGET, FUTURE_CLASS = map(synthetic_id, (20, 21, 24))
KIND, SAME_TITLE_KIND = map(synthetic_id, (28, 29))
OLD, OTHER_OLD, HISTORY, NEW = map(synthetic_id, (32, 33, 41, 40))
OLD_FORM, OTHER_FORM, HISTORY_FORM = map(synthetic_id, (36, 37, 44))
BLOCKED_OLD, BLOCKED_FORM, BLOCKED_NEW, FUTURE = map(synthetic_id, (48, 52, 56, 60))
MISSING_UPDATE = synthetic_id(64)


@dataclass(frozen=True)
class Scope:
    person: str = PERSON
    source: str = SOURCE_CLASS
    target: str = TARGET_CLASS
    old: str = OLD
    form: str = OLD_FORM
    kind: str = KIND
    new: str = NEW
    old_end: str = OLD_END

    def intent(self):
        return {'personId': self.person, 'academicYearId': YEAR, 'sourceClassId': self.source,
                'targetClassId': self.target, 'oldEnrollmentId': self.old, 'originalFormId': self.form,
                'formKindId': self.kind, 'newEnrollmentId': self.new, 'startsOn': START,
                'oldEndsBefore': self.old_end, 'formStartsOn': START, 'formEndsBefore': FORM_END,
                'transferOn': CUT, 'newEndsBefore': YEAR_END}

    def old_match(self):
        return {'id': self.old, 'personId': self.person, 'classGroupId': self.source,
                'startsOn': START, 'endsBefore': self.old_end}

    def form_match(self):
        return {'id': self.form, 'enrollmentId': self.old, 'formKindId': self.kind,
                'startsOn': START, 'endsBefore': FORM_END}

    def new_values(self):
        return {'id': self.new, 'title': PREFIX + ' new enrollment', 'personId': self.person,
                'classGroupId': self.target, 'startsOn': CUT, 'endsBefore': YEAR_END}


# Only these concrete reviewed synthetic tuples, not an arbitrary deployment or
# input-to-filter builder. These test-only variants stay disabled at rest.
PRIMARY = Scope()
BLOCKED = Scope(person=BLOCKED_PERSON, source=BLOCKED_SOURCE, target=BLOCKED_TARGET,
                old=BLOCKED_OLD, form=BLOCKED_FORM, new=BLOCKED_NEW)
SCOPES = {
    'commit': PRIMARY,
    'late': PRIMARY,
    'zero': PRIMARY,
    'stale': replace(PRIMARY, old_end='2027-08-30'),
    'wrong-kind': BLOCKED,
    'overlap': replace(BLOCKED, kind=SAME_TITLE_KIND),
}
LAST = {'commit': 'finish', 'late': 'finish', 'zero': 'one-enrollment',
        'stale': 'old-enrollment', 'wrong-kind': 'original-form', 'overlap': 'no-enrollment-overlap'}
WORKFLOW_KEYS = {case: 'ci60wf' + str(i) for i, case in enumerate(SCOPES)}
REQUEST_IDS = {case: synthetic_id(72 + 4 * i) for i, case in enumerate((*SCOPES, 'typed', 'guest', 'reader'))}


def request_collection():
    return {'name': REQUESTS, 'title': PREFIX + ' requests', 'logging': False,
            'fields': [{'name': 'intent', 'type': 'json', 'interface': 'json'}]}


def request(case):
    scope = SCOPES.get(case, PRIMARY)
    intent = scope.intent()
    if case == 'typed':
        # Test-only refusal: raw JSON number, NOT a supported request identity.
        intent['personId'] = int(intent['personId'])
    return {'id': REQUEST_IDS[case], 'intent': intent}


def trigger(case):
    if case not in SCOPES:
        raise ValueError('Unknown fixed synthetic graph')
    return {'key': WORKFLOW_KEYS[case], 'title': PREFIX + ' ' + case, 'type': 'collection',
            'enabled': False, 'sync': True,
            'config': {'collection': 'main:' + REQUESTS, 'mode': 1, 'rollbackOnFailure': True}}


def record(resource, ident, suffix, **fields):
    return (resource, {'id': ident, 'title': PREFIX + ' ' + suffix, **fields})


def seed_records():
    def enrollment(ident, person, group, *, start=START, end=YEAR_END):
        return record(ENROLLMENTS, ident, 'same-title enrollment', personId=person, classGroupId=group,
                      startsOn=start, endsBefore=end)

    def form(ident, enrollment_id, kind, *, end=YEAR_END):
        return record(FORMS, ident, 'same-title form', enrollmentId=enrollment_id, formKindId=kind,
                      startsOn=START, endsBefore=end)

    return (
        record(YEARS, YEAR, 'year', startsOn=START, endsBefore=YEAR_END),
        *(record(PEOPLE, ident, 'same-name person') for ident in (PERSON, NAMESAKE, BLOCKED_PERSON)),
        *(record(CLASSES, ident, 'same-title class', yearId=YEAR) for ident in
          (SOURCE_CLASS, TARGET_CLASS, OTHER_CLASS, BLOCKED_SOURCE, BLOCKED_TARGET, FUTURE_CLASS)),
        record(KINDS, KIND, 'same-title kind', code='ci-transfer-60-a'),
        record(KINDS, SAME_TITLE_KIND, 'same-title kind', code='ci-transfer-60-b'),
        enrollment(OLD, PERSON, SOURCE_CLASS, end=OLD_END), enrollment(OTHER_OLD, NAMESAKE, OTHER_CLASS),
        enrollment(HISTORY, NAMESAKE, TARGET_CLASS, end=HISTORY_END),
        enrollment(BLOCKED_OLD, BLOCKED_PERSON, BLOCKED_SOURCE, end=OLD_END),
        # Genuine cross-class overlap begins after T yet before the proposed end.
        enrollment(FUTURE, BLOCKED_PERSON, FUTURE_CLASS, start=AFTER),
        form(OLD_FORM, OLD, KIND, end=FORM_END), form(OTHER_FORM, OTHER_OLD, SAME_TITLE_KIND),
        form(HISTORY_FORM, HISTORY, KIND, end=HISTORY_END),
        # An existing original-form row tied to the same-title *different ID*.
        form(BLOCKED_FORM, BLOCKED_OLD, SAME_TITLE_KIND, end=FORM_END),
    )


def includes(wanted, path):
    # Pinned Basic 'equal' is coercive; Array.includes is strict for these scalars.
    return {'calculator': 'includes', 'operands': [[wanted], '{{' + path + '}}']}


def graph(case):
    """Native flow_nodes:create values, in order; caller binds the returned upstream ID."""
    if case not in SCOPES:
        raise ValueError('Unknown fixed synthetic graph')
    scope = SCOPES[case]
    trial_dates = (START, CUT, FORM_END, scope.old_end, YEAR_END)
    if (not all(date.fromisoformat(x).isoformat() == x for x in trial_dates)
            or not START < CUT < FORM_END <= scope.old_end <= YEAR_END or not CUT < YEAR_END or scope.source == scope.target):
        raise ValueError('Invalid reviewed workflow boundaries')
    nodes = []

    def add(label, node_type, config):
        key = 'ci60nd' + str(len(nodes)).zfill(2)
        nodes.append({'key': key, 'title': label, 'type': node_type, 'config': config})
        return key

    def guard(label, checks):
        calc = checks[0] if len(checks) == 1 else {'group': {'type': 'and', 'calculations': checks}}
        return add(label, 'condition', {'engine': 'basic', 'rejectOnFalse': True, 'calculation': calc})

    def query(label, resource, filters, *, required=True):
        return add(label, 'query', {'collection': 'main:' + resource, 'multiple': False,
                                    'failOnEmpty': required, 'params': {'filter': filters}})

    def absent(label, resource, filters):
        now = query(label, resource, filters, required=False)
        guard('no-' + label, [includes(None, '$jobsMapByNodeKey.' + now)])

    def update(label, resource, filters):
        now = add('close-' + label, 'update', {'collection': 'main:' + resource,
                  'params': {'filter': filters, 'values': {'endsBefore': CUT}}})
        guard('one-' + label, [includes(1, '$jobsMapByNodeKey.' + now)])

    guard('typed-intent', [includes(value, '$context.data.intent.' + name)
                           for name, value in scope.intent().items()])
    query('exact-year', YEARS, {'id': YEAR, 'startsOn': START, 'endsBefore': YEAR_END})
    query('exact-person', PEOPLE, {'id': scope.person})
    query('source-class', CLASSES, {'id': scope.source, 'yearId': YEAR})
    query('target-class', CLASSES, {'id': scope.target, 'yearId': YEAR})
    query('exact-kind', KINDS, {'id': scope.kind})
    query('old-enrollment', ENROLLMENTS, scope.old_match())
    query('original-form', FORMS, scope.form_match())
    absent('enrollment-overlap', ENROLLMENTS, {'$and': [
        {'personId': scope.person}, {'id': {'$ne': scope.old}}, {'$or': [
            {'classGroupId': scope.target}, {'startsOn': None}, {'endsBefore': None},
            {'$and': [{'startsOn': {'$lt': YEAR_END}}, {'endsBefore': {'$gt': CUT}}]},
        ]},
    ]})
    absent('another-form', FORMS, {'$and': [
        {'enrollmentId': scope.old}, {'id': {'$ne': scope.form}},
        {'$or': [{'endsBefore': None}, {'endsBefore': {'$gt': CUT}}]},
    ]})
    absent('new-key', ENROLLMENTS, {'id': scope.new})
    update('form', FORMS, scope.form_match())
    update('enrollment', ENROLLMENTS, (scope.old_match() if case != 'zero'
           else scope.old_match() | {'id': MISSING_UPDATE}))
    created = add('create-enrollment', 'create', {'collection': 'main:' + ENROLLMENTS,
                  'params': {'values': scope.new_values()}})
    guard('exact-new-enrollment', [includes(value, '$jobsMapByNodeKey.' + created + '.' + name)
                                    for name, value in scope.new_values().items()])
    add('finish', 'end', {'endStatus': -1 if case == 'late' else 1})
    return nodes


def document():
    return {'platform': '2.2.53', 'synthetic_only': True, 'request_collection': request_collection(),
            'school_fixtures': [{'action': table + ':create', 'values': vals} for table, vals in seed_records()],
            'positive': {'workflow': trigger('commit'), 'linear_nodes': graph('commit'),
                         'request': request('commit')},
            'late_rollback_test': {'workflow': trigger('late'), 'linear_nodes': graph('late'),
                                   'request': request('late')}}


if __name__ == '__main__':
    if sys.argv[1:] != ['--print-synthetic-config']:
        raise SystemExit('Use --print-synthetic-config for the offline fixed rehearsal configuration')
    print(json.dumps(document(), ensure_ascii=True, sort_keys=True, indent=2))
