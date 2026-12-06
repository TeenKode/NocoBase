"""Validate the draft governance catalog against the literal registry inventory."""
import ast
import copy
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
FIELDS = {'module', 'proposedOwner', 'authoritativeSource', 'qualityRule', 'sensitivity', 'access'}
MODULES = {'CORE', 'EDU', 'HR', 'PRE', 'REPORT', 'SOC'}
OWNERS = {'administration', 'data-steward', 'education', 'hr', 'preschool', 'reporting', 'social-support', 'meal-services'}
SENSITIVITY = {'internal', 'personal', 'restricted-personal'}


def registry_names(path):
    source = ast.parse(path.read_text(encoding='utf-8'))
    matches = [node.value for node in source.body if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == 'REGISTRIES' for target in node.targets)]
    if len(matches) != 1:
        raise ValueError('Expected one literal registry inventory')
    names = [entry[0] for entry in ast.literal_eval(matches[0])]
    if len(names) != len(set(names)) or not names:
        raise ValueError('Duplicate or empty registry inventory')
    return set(names)


def validate(catalog, expected):
    if (set(catalog) != {'schema', 'status', 'retentionAndLegalBasis', 'registries'}
            or type(catalog['schema']) is not int or catalog['schema'] != 1
            or catalog['status'] != 'draft-synthetic-only'
            or catalog['retentionAndLegalBasis'] != 'pending-owner-approval'
            or set(catalog['registries']) != expected):
        raise ValueError('Unapproved policy or incomplete registry coverage')
    for name, row in catalog['registries'].items():
        access = 'root-and-scoped-catalog-reader' if name == 'schoolSites' else 'root-only'
        if (set(row) != FIELDS or row['module'] not in MODULES
                or row['proposedOwner'] not in OWNERS or row['sensitivity'] not in SENSITIVITY
                or row['access'] != access or any(not isinstance(value, str) or not value.strip()
                                                  for value in row.values())):
            raise ValueError('Invalid governance draft: ' + name)


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((ROOT.parent / 'docs' / 'school-registry-governance.json').read_text(encoding='utf-8'))
        self.expected = registry_names(ROOT / 'school-model.py')

    def test_exact_coverage(self):
        validate(self.catalog, self.expected)

    def test_missing_and_extra_registry_denied(self):
        for change in (lambda x: x['registries'].pop('schoolPeople'),
                       lambda x: x['registries'].update(other={})):
            bad = copy.deepcopy(self.catalog)
            change(bad)
            with self.assertRaises(ValueError): validate(bad, self.expected)

    def test_policy_promotion_and_access_expansion_denied(self):
        for change in (lambda x: x.update(status='approved'),
                       lambda x: x.update(retentionAndLegalBasis='approved'),
                       lambda x: x['registries']['schoolPeople'].update(access='reader'),
                       lambda x: x['registries']['schoolSites'].update(access='public'),
                       lambda x: x['registries']['schoolPeople'].update(authoritativeSource='')):
            bad = copy.deepcopy(self.catalog)
            change(bad)
            with self.assertRaises(ValueError): validate(bad, self.expected)


if __name__ == '__main__': unittest.main()
