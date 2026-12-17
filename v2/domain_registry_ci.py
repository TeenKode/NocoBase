"""Synthetic native API round trips for dated CORE/EDU/HR relationships."""
from datetime import date, timedelta
from decimal import Decimal
import json

from core_registry_ci import key


def exercise(call, root, *, scope_link):
    def create(collection, title, **fields):
        row = call(collection + ':create', token=root, values={'title': title, **fields}, expected=(200, 201))
        record_id = str(row['id'])
        found = call(collection + ':get', token=root, query={'filterByTk': record_id})
        assert str(found['id']) == record_id and found['title'] == title
        for field, value in fields.items():
            if field == 'rate':
                assert Decimal(str(found[field])) == Decimal(str(value)), f'{collection}: {field} round-trip differs'
            else:
                assert str(found[field]) == str(value), f'{collection}: {field} round-trip differs'
        return record_id

    period = {'startsOn': '2026-09-01', 'endsBefore': '2027-09-01'}
    student = create('schoolPeople', 'Синтетический ученик CORE')
    adult = create('schoolPeople', 'Синтетический взрослый CORE')
    assert student != adult
    role = create('schoolRoleKinds', 'Ученик', code='ci-student')
    relation = create('schoolRelationKinds', 'Родство', code='ci-family')
    create('schoolPersonRoles', 'Роль ученика', personId=student, roleKindId=role, **period)
    family = create('schoolPersonRelations', 'Родственная связь', personId=student,
                    relatedPersonId=adult, relationKindId=relation, legalRepresentation=False, **period)
    create('schoolRepresentationPeriods', 'Отдельное представительство',
                            personId=student, representativeId=adult, basisReference='synthetic-basis', **period)
    family_after = call('schoolPersonRelations:get', token=root, query={'filterByTk': family})
    assert family_after['legalRepresentation'] is False
    assert str(family_after['personId']) == student and str(family_after['relatedPersonId']) == adult
    year = create('schoolAcademicYears', 'Синтетический учебный год CORE', **period)
    program = create('schoolEducationPrograms', 'Синтетическая программа CORE')
    first_class = create('schoolClasses', 'Синтетический класс 1', yearId=year, programId=program)
    second_class = create('schoolClasses', 'Синтетический класс 2', yearId=year, programId=program)
    first = create('schoolEnrollments', 'Первый период', personId=student, classGroupId=first_class,
                   startsOn='2026-09-01', endsBefore='2027-01-11')
    second = create('schoolEnrollments', 'Второй период', personId=student, classGroupId=second_class,
                    startsOn='2027-01-11', endsBefore='2027-09-01')
    original = call('schoolEnrollments:get', token=root, query={'filterByTk': first})
    assert original['endsBefore'] == '2027-01-11' and str(original['classGroupId']) == first_class
    form = create('schoolEducationFormKinds', 'Очная', code='ci-full-time')
    create('schoolEducationArrangements', 'Форма обучения', enrollmentId=second, formKindId=form,
           startsOn='2027-01-11', endsBefore='2027-09-01')
    create('schoolGraduationResults', 'Синтетический выпуск', personId=student, programId=program,
           graduatedOn='2027-06-01')
    organization = create('schoolOrganizations', 'Синтетический работодатель CORE', code='ci-employer')
    kind = create('schoolEmploymentKinds', 'Основная работа', code='ci-primary')
    employment = create('schoolEmploymentPeriods', 'Трудовой период', personId=adult,
                        organizationId=organization, employmentKindId=kind, **period)
    position = create('schoolPositions', 'Синтетическая должность CORE')
    assignment = create('schoolAssignments', 'Назначение', personId=adult, employmentPeriodId=employment,
                        positionId=position, **period)
    create('schoolWorkloadFacts', 'Нагрузка 0,5 ставки', assignmentId=assignment,
           rate=0.5, minutesPerWeek=1080, **period)
    create('schoolQualifications', 'Синтетическая квалификация', personId=adult, awardedOn='2026-01-01')
    create('schoolProfessionalDevelopment', 'Синтетическое обучение сотрудника', personId=adult,
           startsOn='2026-10-01', endsBefore='2026-10-03', hours=16)
    # SOC facts are separate from people, accounts and enrollment roles.
    # Use only neutral synthetic labels; no diagnostic or documentary fields.
    support_department = create('departments', 'Синтетическое подразделение SOC')
    support_kind = create('schoolSupportKinds', 'Синтетическая мера поддержки', code='ci-support')
    meal_kind = create('schoolMealKinds', 'Синтетическое обеспечение питанием', code='ci-meal')
    create('schoolEligibilityPeriods', 'Синтетический период поддержки', personId=student,
           departmentId=support_department, supportKindId=support_kind, **period)
    create('schoolMealCoveragePeriods', 'Синтетический период питания', personId=student,
           departmentId=support_department, mealKindId=meal_kind, **period)
    form_version = create('schoolReportFormVersions', 'Версия синтетической формы PRE',
                          formCode='INTERNAL-SYNTHETIC-PRE', formVersion='demo-v1')
    draft = exercise_preschool(call, root, create, scope_link=scope_link, year=year, period=period)
    create('schoolReportDraftFormLinks', 'Явная синтетическая ссылка PRE',
           draftId=draft, formDefinitionId=form_version)
    print('CORE/EDU/HR/SOC: native dated records, separate representation, class transfer, employment and support round-tripped')


def exercise_preschool(call, root, create, *, scope_link, year, period):
    """Exercise a synthetic internal cut, not a statutory report calculation."""
    department = str(scope_link['departmentId'])
    scope = str(scope_link['scopeId'])
    old = create('schoolPreschoolGroups', 'Синтетическая группа А', yearId=year, departmentId=department)
    new = create('schoolPreschoolGroups', 'Синтетическая группа Б', yearId=year, departmentId=department)
    outside = create('departments', 'Другое синтетическое подразделение')
    other = create('schoolPreschoolGroups', 'Группа вне периметра', yearId=year, departmentId=outside)
    child = create('schoolPeople', 'Воспитанник PRE')
    namesake = create('schoolPeople', 'Воспитанник PRE')
    third = create('schoolPeople', 'Воспитанник вне периметра')
    if len({child, namesake, third}) != 3 or len({old, new, other}) != 3:
        raise ValueError('Synthetic people or groups lost their distinct identities')

    previous = create('schoolPreschoolEnrollments', 'До перевода', personId=child, groupId=old,
                      startsOn=period['startsOn'], endsBefore='2026-12-31')
    current = create('schoolPreschoolEnrollments', 'После перевода', personId=child, groupId=new,
                     startsOn='2026-12-31', endsBefore=period['endsBefore'])
    continuous = create('schoolPreschoolEnrollments', 'Без перевода', personId=namesake, groupId=old, **period)
    create('schoolPreschoolEnrollments', 'В другом подразделении', personId=third, groupId=other, **period)
    report = create('schoolReportPeriods', 'Декабрь PRE', startsOn='2026-12-01', endsBefore='2027-01-01')
    draft = create('schoolReportDrafts', 'Синтетический срез PRE', periodId=report,
                   scopeId=scope, definitionVersion='synthetic-preschool-v1')
    # Resolve the stored references, not a site name or the record creation time.
    saved = call('schoolReportDrafts:get', token=root, query={'filterByTk': draft})
    if str(saved['scopeId']) != scope or str(saved['periodId']) != report:
        raise ValueError('Unexpected report scope or period')
    interval = call('schoolReportPeriods:get', token=root, query={'filterByTk': str(saved['periodId'])})
    as_of = date.fromisoformat(interval['endsBefore']) - timedelta(days=1)
    if not (key(interval) == report and as_of.isoformat() == '2026-12-31' and
            interval['startsOn'] <= as_of.isoformat() and
            scope_link['startsOn'] <= as_of.isoformat() < scope_link['endsBefore']):
        raise ValueError('Report date outside the synthetic reporting scope')

    def rows(collection, **filters):
        result = call(collection + ':list', token=root, query={'filter': json.dumps(filters), 'pageSize': 200})
        if not isinstance(result, list) or len(result) >= 200:
            raise ValueError('Incomplete preschool fixture')
        return result

    groups = rows('schoolPreschoolGroups', yearId=year, departmentId=department)
    if sorted(key(group) for group in groups) != sorted([old, new]):
        raise ValueError('Unexpected groups in the synthetic reporting scope')
    for day, expected in (
        ('2026-08-31', []),
        (period['startsOn'], [(previous, child, old), (continuous, namesake, old)]),
        ((as_of - timedelta(days=1)).isoformat(), [(previous, child, old), (continuous, namesake, old)]),
        (as_of.isoformat(), [(current, child, new), (continuous, namesake, old)]),
        (period['endsBefore'], []),
    ):
        actual = []
        for group in groups:
            # Both dates are known in this fixture. No policy is inferred for
            # missing dates or open intervals, which still require owner input.
            enrollments = rows('schoolPreschoolEnrollments', groupId=key(group),
                               startsOn={'$dateNotAfter': day}, endsBefore={'$dateAfter': day})
            for enrollment in enrollments:
                actual.append((key(enrollment), str(enrollment['personId']), str(enrollment['groupId'])))
        if sorted(actual) != sorted(expected):
            raise ValueError('Unexpected preschool membership on ' + day)
    print('PRE/REPORT: native scoped transfer and draft period verified; same-name identities preserved')
    return draft
