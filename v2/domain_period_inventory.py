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


PEOPLE_LINKS = (('schoolPersonRelations', 'relatedPersonId'),
                ('schoolRepresentationPeriods', 'representativeId'))


def validate_inventory(path):
    source = ast.parse(Path(path).read_text(encoding='utf-8'))
    definitions = [node.value for node in source.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'REGISTRIES'
                           for target in node.targets)]
    if len(definitions) != 1:
        raise ValueError('Expected one literal registry inventory')
    names = set()
    periods = set()
    for name, _, scalars, associations in ast.literal_eval(definitions[0]):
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


def migration_statements():
    # Static audited table names, no names derived from external inputs.
    return [f'ALTER TABLE public."{name}" ADD CONSTRAINT ck_school_period {PERIOD};'
            for name in PERIOD_TABLES]
