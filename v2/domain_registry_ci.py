"""Synthetic native API round trips for dated CORE/EDU/HR relationships."""
from decimal import Decimal


def exercise(call, root):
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
    print('CORE/EDU/HR/SOC: native dated records, separate representation, class transfer, employment and support round-tripped')
