"""Fixed synthetic stock workload cutover; emits offline config, never requests."""
from dataclasses import dataclass, replace
from datetime import date
import json
import re
import sys

from edu_transfer_workflow_recipe import includes


REQUESTS = 'ciHrWorkloadChangeRequests'
DEPARTMENTS, PEOPLE, POSITIONS = 'departments', 'schoolPeople', 'schoolPositions'
ORGANIZATIONS, KINDS = 'schoolOrganizations', 'schoolEmploymentKinds'
EMPLOYMENTS, ASSIGNMENTS, FACTS = 'schoolEmploymentPeriods', 'schoolAssignments', 'schoolWorkloadFacts'
RESOURCES = (DEPARTMENTS, PEOPLE, POSITIONS, ORGANIZATIONS, KINDS, EMPLOYMENTS, ASSIGNMENTS, FACTS)
PREFIX = 'CI HR 63'
S, T, E = '2029-09-01', '2030-01-15', '2030-07-01'
BEFORE, AFTER = '2030-01-14', '2030-01-16'
EMP_START, EMP_END, SHORT_END = '2029-07-01', '2030-09-01', '2030-04-01'
FUTURE_OVERLAP = '2030-02-01'
OLD_RATE, NEW_RATE, CONTROL_RATE, LOOKALIKE_RATE = '0.5000', '0.3333', '0.2501', '7.1250'
OLD_MINUTES, NEW_MINUTES, CONTROL_MINUTES = 1080, 900, 620
ID_BASE = 9007199254786000


def sid(offset):
    return str(ID_BASE + offset)


DEPARTMENT, LOOKALIKE, NEGATIVE_DEPT = map(sid, (0, 1, 2))
PERSON, NAMESAKE = map(sid, (4, 5))
POSITION, LOOKALIKE_POSITION = map(sid, (8, 9))
EMPLOYER, KIND = map(sid, (12, 16))
EMPLOYMENT, OTHER_EMPLOYMENT, SHORT_EMPLOYMENT = map(sid, (20, 21, 22))
ASSIGNMENT, OTHER_ASSIGNMENT = map(sid, (24, 25))
LOOKALIKE_ASSIGNMENT, WRONG_ASSIGNMENT, SHORT_ASSIGNMENT, OVERLAP_ASSIGNMENT = map(sid, (28, 32, 36, 40))
OLD, CONTROL, NEW, COLLISION = map(sid, (44, 45, 48, 49))
WRONG_OLD, SHORT_OLD, OVERLAP_OLD, COMPETITOR = map(sid, (52, 56, 60, 61))
WRONG_NEW, SHORT_NEW, OVERLAP_NEW = map(sid, (64, 68, 72))
UNKNOWN_ASSIGNMENT, UNKNOWN_OLD, UNKNOWN_NEW, UNDATED_COMPETITOR = map(sid, (76, 80, 84, 88))


@dataclass(frozen=True)
class Scope:
    department: str = DEPARTMENT
    person: str = PERSON
    position: str = POSITION
    employment: str = EMPLOYMENT
    assignment: str = ASSIGNMENT
    old: str = OLD
    new: str = NEW
    end: str = E
    old_rate: str = OLD_RATE
    old_minutes: int = OLD_MINUTES

    def assignment_match(self):
        return {'id': self.assignment, 'departmentId': self.department, 'personId': self.person,
                'positionId': self.position, 'employmentPeriodId': self.employment,
                'startsOn': S, 'endsBefore': E}

    def employment_match(self):
        return {'id': self.employment, 'personId': self.person, 'organizationId': EMPLOYER,
                'employmentKindId': KIND, 'startsOn': EMP_START, 'endsBefore': EMP_END}

    def old_match(self):
        return {'id': self.old, 'title': PREFIX + ' same-title workload',
                'assignmentId': self.assignment, 'startsOn': S, 'endsBefore': self.end,
                'rate': self.old_rate, 'minutesPerWeek': self.old_minutes}

    def new_values(self):
        return {'id': self.new, 'title': PREFIX + ' successor workload',
                'assignmentId': self.assignment, 'startsOn': T, 'endsBefore': self.end,
                'rate': NEW_RATE, 'minutesPerWeek': NEW_MINUTES}

    def intent(self):
        return {'departmentId': self.department, 'personId': self.person, 'positionId': self.position,
                'employmentPeriodId': self.employment, 'assignmentId': self.assignment,
                'oldWorkloadId': self.old, 'newWorkloadId': self.new, 'startsOn': S,
                'changeOn': T, 'oldEndsBefore': self.end, 'newEndsBefore': self.end,
                'oldRate': self.old_rate, 'oldMinutesPerWeek': self.old_minutes,
                'newRate': NEW_RATE, 'newMinutesPerWeek': NEW_MINUTES}


PRIMARY = Scope()
SCOPES = {
    'commit': PRIMARY,
    'late': PRIMARY,
    'stale-date': replace(PRIMARY, end='2030-06-30'),
    'stale-rate': replace(PRIMARY, old_rate='0.5001'),
    'stale-minutes': replace(PRIMARY, old_minutes=1079),
    'wrong-person': replace(PRIMARY, department=NEGATIVE_DEPT, assignment=WRONG_ASSIGNMENT,
                            employment=OTHER_EMPLOYMENT, old=WRONG_OLD, new=WRONG_NEW),
    'short-employment': replace(PRIMARY, department=NEGATIVE_DEPT, assignment=SHORT_ASSIGNMENT,
                                employment=SHORT_EMPLOYMENT, old=SHORT_OLD, new=SHORT_NEW),
    'overlap': replace(PRIMARY, department=NEGATIVE_DEPT, assignment=OVERLAP_ASSIGNMENT,
                       old=OVERLAP_OLD, new=OVERLAP_NEW),
    'unknown-fact': replace(PRIMARY, department=NEGATIVE_DEPT, assignment=UNKNOWN_ASSIGNMENT,
                            old=UNKNOWN_OLD, new=UNKNOWN_NEW),
}
REFUSED_INPUTS = {
    'numeric-id': ('oldWorkloadId', int(OLD)),
    'numeric-rate': ('newRate', 0.3333),
    'string-minutes': ('newMinutesPerWeek', str(NEW_MINUTES)),
}
LAST = {'commit': 'finish', 'late': 'append-workload',
        'stale-date': 'old-workload', 'stale-rate': 'old-workload', 'stale-minutes': 'old-workload',
        'wrong-person': 'exact-linked-employment', 'short-employment': 'exact-linked-employment',
        'overlap': 'no-competing-workload', 'unknown-fact': 'no-competing-workload'}
WORKFLOW_KEYS = {case: 'ci63work' + str(i) for i, case in enumerate(SCOPES)}
REQUEST_IDS = {case: sid(100 + 4 * i) for i, case in enumerate((*SCOPES, *REFUSED_INPUTS, 'guest', 'reader'))}


def request_collection():
    return {'name': REQUESTS, 'title': PREFIX + ' requests', 'logging': False,
            'fields': [{'name': 'intent', 'type': 'json', 'interface': 'json'}]}


def request(case):
    if case not in REQUEST_IDS:
        raise ValueError('Unknown fixed synthetic request')
    intent = SCOPES.get(case, PRIMARY).intent()
    if case in REFUSED_INPUTS:
        field, value = REFUSED_INPUTS[case]
        intent[field] = value
    return {'id': REQUEST_IDS[case], 'intent': intent}


def trigger(case):
    if case not in SCOPES:
        raise ValueError('Unknown fixed synthetic workflow')
    return {'key': WORKFLOW_KEYS[case], 'title': PREFIX + ' ' + case, 'type': 'collection',
            'enabled': False, 'sync': True,
            'config': {'collection': 'main:' + REQUESTS, 'mode': 1, 'rollbackOnFailure': True}}


def record(resource, ident, label, **fields):
    return resource, {'id': ident, 'title': PREFIX + ' ' + label, **fields}


def seed_records():
    def employment(ident, person, end=EMP_END):
        return record(EMPLOYMENTS, ident, 'same-title employment', personId=person,
                      startsOn=EMP_START, endsBefore=end, organizationId=EMPLOYER, employmentKindId=KIND)

    def assignment(ident, department, person, employment_id, position=POSITION):
        return record(ASSIGNMENTS, ident, 'same-title assignment', personId=person, positionId=position,
                      departmentId=department, employmentPeriodId=employment_id, startsOn=S, endsBefore=E)

    def fact(ident, assignment_id, rate=OLD_RATE, minutes=OLD_MINUTES, start=S):
        return record(FACTS, ident, 'same-title workload', assignmentId=assignment_id,
                      startsOn=start, endsBefore=E, rate=rate, minutesPerWeek=minutes)

    return (
        record(DEPARTMENTS, DEPARTMENT, 'same-name department'),
        record(DEPARTMENTS, LOOKALIKE, 'same-name department'),
        record(DEPARTMENTS, NEGATIVE_DEPT, 'negative-fixture department'),
        *(record(PEOPLE, name, 'same-name person') for name in (PERSON, NAMESAKE)),
        *(record(POSITIONS, name, 'same-name position') for name in (POSITION, LOOKALIKE_POSITION)),
        record(ORGANIZATIONS, EMPLOYER, 'synthetic employer', code='ci-hr63-employer'),
        record(KINDS, KIND, 'synthetic employment kind', code='ci-hr63-kind'),
        employment(EMPLOYMENT, PERSON), employment(OTHER_EMPLOYMENT, NAMESAKE),
        employment(SHORT_EMPLOYMENT, PERSON, end=SHORT_END),
        assignment(ASSIGNMENT, DEPARTMENT, PERSON, EMPLOYMENT),
        assignment(OTHER_ASSIGNMENT, DEPARTMENT, NAMESAKE, OTHER_EMPLOYMENT),
        assignment(LOOKALIKE_ASSIGNMENT, LOOKALIKE, PERSON, EMPLOYMENT, LOOKALIKE_POSITION),
        assignment(WRONG_ASSIGNMENT, NEGATIVE_DEPT, PERSON, OTHER_EMPLOYMENT),
        assignment(SHORT_ASSIGNMENT, NEGATIVE_DEPT, PERSON, SHORT_EMPLOYMENT),
        assignment(OVERLAP_ASSIGNMENT, NEGATIVE_DEPT, PERSON, EMPLOYMENT),
        assignment(UNKNOWN_ASSIGNMENT, NEGATIVE_DEPT, PERSON, EMPLOYMENT),
        fact(OLD, ASSIGNMENT), fact(CONTROL, OTHER_ASSIGNMENT, CONTROL_RATE, CONTROL_MINUTES),
        # Same JS Number as the fresh successor; a different exact id and assignment.
        fact(COLLISION, LOOKALIKE_ASSIGNMENT, LOOKALIKE_RATE, 1500),
        fact(WRONG_OLD, WRONG_ASSIGNMENT), fact(SHORT_OLD, SHORT_ASSIGNMENT),
        fact(OVERLAP_OLD, OVERLAP_ASSIGNMENT),
        # Begins after T, yet competes before E. No implicit selection of a winner.
        fact(COMPETITOR, OVERLAP_ASSIGNMENT, start=FUTURE_OVERLAP),
        fact(UNKNOWN_OLD, UNKNOWN_ASSIGNMENT), fact(UNDATED_COMPETITOR, UNKNOWN_ASSIGNMENT, start=None),
    )


def verify_reviewed_scope(scope):
    boundary = (EMP_START, S, T, scope.end, E, EMP_END)
    if (not all(type(item) is str and date.fromisoformat(item).isoformat() == item for item in boundary)
            or not EMP_START <= S < T < scope.end <= E <= EMP_END
            or scope.old == scope.new):
        raise ValueError('Invalid fixed workload bounds')
    if not all(type(item) is str and re.fullmatch(r'[1-9][0-9]{0,18}', item)
               and 2**53 < int(item) <= 2**63 - 1
               for item in (scope.department, scope.person, scope.position, scope.employment,
                            scope.assignment, scope.old, scope.new)):
        raise ValueError('Invalid fixed workload identities')
    if (not all(type(x) is str and re.fullmatch(r'(?:0|[1-9][0-9]{0,5})\.[0-9]{4}', x)
                for x in (scope.old_rate, NEW_RATE))
            or not all(type(x) is int and 0 <= x < 2**31 for x in (scope.old_minutes, NEW_MINUTES))):
        raise ValueError('Invalid separately reviewed workload values')


def graph(case):
    """Fixed linear stock node values, in order; bind the exact returned upstream ID."""
    if case not in SCOPES:
        raise ValueError('Unknown fixed synthetic workflow')
    scope = SCOPES[case]
    verify_reviewed_scope(scope)
    nodes = []

    def add(label, kind, config):
        key = 'ci63node' + str(len(nodes)).zfill(2)
        nodes.append({'key': key, 'title': label, 'type': kind, 'config': config})
        return key

    def guard(label, checks):
        calc = checks[0] if len(checks) == 1 else {'group': {'type': 'and', 'calculations': checks}}
        return add(label, 'condition', {'engine': 'basic', 'rejectOnFalse': True, 'calculation': calc})

    def query(label, collection, values, required=True):
        return add(label, 'query', {'collection': 'main:' + collection, 'multiple': False,
                                    'failOnEmpty': required, 'params': {'filter': values}})

    def absent(label, values):
        result = query(label, FACTS, values, required=False)
        guard('no-' + label, [includes(None, '$jobsMapByNodeKey.' + result)])

    guard('typed-intent', [includes(value, '$context.data.intent.' + field) for field, value in scope.intent().items()])
    query('exact-department', DEPARTMENTS, {'id': scope.department})
    query('exact-person', PEOPLE, {'id': scope.person})
    query('exact-position', POSITIONS, {'id': scope.position})
    query('exact-assignment', ASSIGNMENTS, scope.assignment_match())
    query('exact-linked-employment', EMPLOYMENTS, scope.employment_match())
    query('old-workload', FACTS, scope.old_match())
    # This is one reviewed replacement, not generic timeline editing.
    # Refuse every other observation on the exact assignment, including any
    # duplicate, partial, invalid, non-overlapping, or future-overlapping one.
    absent('competing-workload', {'assignmentId': scope.assignment, 'id': {'$ne': scope.old}})
    absent('occupied-successor', {'id': scope.new})
    closed = add('close-old', 'update', {'collection': 'main:' + FACTS,
                'params': {'filter': scope.old_match(), 'values': {'endsBefore': T}}})
    guard('one-old', [includes(1, '$jobsMapByNodeKey.' + closed)])
    query('read-closed-old', FACTS, scope.old_match() | {'endsBefore': T})
    new_values = scope.new_values()
    # Dedicated negative graph fails precisely at the real stock Create.
    # Before this one injected id it is identical to the positive graph.
    attempted = new_values | {'id': COLLISION} if case == 'late' else dict(new_values)
    add('append-workload', 'create', {'collection': 'main:' + FACTS, 'params': {'values': attempted}})
    query('read-successor', FACTS, new_values)
    add('finish', 'end', {'endStatus': 1})
    return nodes


def document():
    return {'platform': '2.2.53', 'synthetic_only': True, 'request_collection': request_collection(),
            'school_fixtures': [{'action': table + ':create', 'values': values} for table, values in seed_records()],
            'positive': {'workflow': trigger('commit'), 'linear_nodes': graph('commit'), 'request': request('commit')},
            'late_create_collision_test': {'workflow': trigger('late'), 'linear_nodes': graph('late'),
                                           'request': request('late')}}


if __name__ == '__main__':
    if sys.argv[1:] != ['--print-synthetic-config']:
        raise SystemExit('Use --print-synthetic-config for the fixed synthetic rehearsal')
    print(json.dumps(document(), ensure_ascii=True, allow_nan=False, sort_keys=True, indent=2))
