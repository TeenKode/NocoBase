"""Synthetic CORE-01 API scenarios; only called by disposable native CI."""
import json


def key(record):
    value = record['id']
    if isinstance(value, bool) or not isinstance(value, (int, str)) or not str(value):
        raise ValueError('Unexpected native record key')
    return str(value)


def exercise(call, root):
    def create(name, title, **values):
        return call(name + ':create', token=root, values={'title': title, **values}, expected=(200, 201))

    def linked(name, title, **relations):
        record = create(name, title, **relations, startsOn='2026-09-01', endsBefore='2027-09-01')
        found = call(name + ':get', token=root, query={'filterByTk': key(record)})
        assert key(found) == key(record)
        for field, value in relations.items():
            assert str(found[field]) == str(value), f'{name}: native relation differs'
        assert found['startsOn'] == '2026-09-01'
        assert found['endsBefore'] == '2027-09-01'
        return found

    departments = call('departments:list', token=root, query={'filter': json.dumps({'title': 'Переименованный корпус'})})
    assert len(departments) == 1
    department = key(departments[0])
    organization = key(create('schoolOrganizations', 'Синтетическое юрлицо', code='cf-org'))
    site = key(create('schoolSites', 'Синтетический адрес', organizationId=organization,
                      departmentId=department, published=False))
    scope = key(create('schoolReportingScopes', 'Синтетический периметр', organizationId=organization, code='cf-scope'))
    linked('schoolOrganizationDepartments', 'Организация и подразделение', organizationId=organization, departmentId=department)
    linked('schoolScopeDepartments', 'Подразделение в периметре', scopeId=scope, departmentId=department)
    linked('schoolScopeSites', 'Площадка в периметре', scopeId=scope, siteId=site)
    license_record = create('schoolLicenses', 'Синтетическая лицензия', organizationId=organization, number='CI-LICENSE')
    verified_license = call('schoolLicenses:get', token=root, query={'filterByTk': key(license_record)})
    assert str(verified_license['organizationId']) == organization and verified_license['number'] == 'CI-LICENSE'
    person = key(create('schoolPeople', 'Синтетическая запись CORE'))
    source = key(create('schoolIdentifierSources', 'Синтетический источник', code='ci-source'))
    for collection, field, target in (
        ('schoolPersonExternalIds', 'personId', person),
        ('schoolOrganizationExternalIds', 'organizationId', organization),
        ('schoolSiteExternalIds', 'siteId', site),
    ):
        linked(collection, 'Синтетический внешний ID', sourceId=source, externalId='opaque-ci-id', **{field: target})
    print('CORE-01: native organization, scope, license and external ID relations round-tripped')
