"""Static constraint inventory for the signed school model and CI."""
import ast
from pathlib import Path

PERIOD_TABLES = (
    'schoolPersonRoles', 'schoolPersonRelations', 'schoolRepresentationPeriods',
    'schoolAcademicYears', 'schoolEnrollments', 'schoolEducationArrangements',
    'schoolEmploymentPeriods', 'schoolAssignments', 'schoolWorkloadFacts',
    'schoolProfessionalDevelopment', 'schoolPreschoolEnrollments', 'schoolReportPeriods',
    'schoolOrganizationDepartments', 'schoolScopeDepartments', 'schoolScopeSites',
    'schoolLicenses', 'schoolPersonExternalIds', 'schoolOrganizationExternalIds',
    'schoolSiteExternalIds', 'schoolEligibilityPeriods', 'schoolMealCoveragePeriods',
)
PERIOD = 'CHECK ("startsOn" IS NULL OR "endsBefore" IS NULL OR "startsOn" < "endsBefore")'


REPORT_SELECTIONS = 'schoolReportDraftFormLinks'
REPORT_PAIR = 'uq_school_report_selection_pair'
REPORT_REFS = (
    ('draftId', 'schoolReportDrafts', 'fk_school_form_selection_draft'),
    ('formDefinitionId', 'schoolReportFormVersions', 'fk_school_form_selection_definition'),
)

PEOPLE_LINKS = (('schoolPersonRelations', 'relatedPersonId'),
                ('schoolRepresentationPeriods', 'representativeId'))


def _registry_definitions(path):
    source = ast.parse(Path(path).read_text(encoding='utf-8'))
    definitions = [node.value for node in source.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'REGISTRIES'
                           for target in node.targets)]
    if len(definitions) != 1:
        raise ValueError('Expected one literal registry inventory')
    return ast.literal_eval(definitions[0])


def validate_inventory(path):
    names = set()
    periods = set()
    for name, _, scalars, associations in _registry_definitions(path):
        if name in names:
            raise ValueError('Duplicate registry')
        names.add(name)
        fields = {}
        for key, _, kind in scalars:
            if key in fields:
                raise ValueError('Duplicate registry field')
            fields[key] = kind
        if 'startsOn' in fields or 'endsBefore' in fields:
            if fields.get('startsOn') != 'dateOnly' or fields.get('endsBefore') != 'dateOnly':
                raise ValueError('Incomplete or incompatible period fields')
            periods.add(name)
        other = dict(PEOPLE_LINKS).get(name)
        if other:
            # The native m2o modeling API creates <link>Id. Do not bind the
            # CHECK to a similarly named identifier targeting a different registry.
            for key in ('personId', other):
                targets = [target for link, _, target in associations if link + 'Id' == key]
                if key in fields or targets != ['schoolPeople']:
                    raise ValueError('Incompatible school person link')
    if 'schoolPeople' not in names or periods != set(PERIOD_TABLES):
        raise ValueError('Period constraint coverage differs from native model')
    return len(periods)


def validate_report_inventory(path):
    entries = _registry_definitions(path)
    names = {entry[0] for entry in entries}
    required = {REPORT_SELECTIONS, *(target for _, target, _ in REPORT_REFS)}
    selected = [entry for entry in entries if entry[0] == REPORT_SELECTIONS]
    if not required <= names or len(names) != len(entries) or len(selected) != 1:
        raise ValueError('Missing exact native report selection inventory')
    _, _, scalars, associations = selected[0]
    expected = {key: 'integer' for key, _, _ in REPORT_REFS}
    if {name: kind for name, _, kind in scalars} != expected or len(scalars) != len(expected) or associations:
        raise ValueError('Unexpected scalar report selection model')
    if any(target == REPORT_SELECTIONS for _, _, _, associations in entries for _, _, target in associations):
        raise ValueError('Existing collections cannot project report selections')


def migration_statements():
    # Static audited table names, no names derived from external inputs.
    return [f'ALTER TABLE public."{name}" ADD CONSTRAINT ck_school_period {PERIOD};'
            for name in PERIOD_TABLES]
