"""Exercise the documented offline compare CLI with two synthetic packs."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
from report_catalog import CELL, COORD
import report_catalog_diff


SCRIPTS = Path(__file__).resolve().parent
EXAMPLE = SCRIPTS.parent / 'examples' / 'report-catalog'
NAMES = ('catalog', 'inventory', 'references')


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.packs = {side: {name: self.root / side / f'{name}.json' for name in NAMES}
                      for side in ('old', 'new')}
        for paths in self.packs.values():
            paths['catalog'].parent.mkdir()
        self.reset()

    def reset(self):
        for side, paths in self.packs.items():
            source = EXAMPLE if side == 'old' else EXAMPLE / 'demo-v2'
            for dest in paths.values():
                shutil.copyfile(source / dest.name, dest)

    def paths(self, side):
        return tuple(self.packs[side][name] for name in NAMES)

    def run_cli(self, module, *args):
        return subprocess.run([sys.executable, str(SCRIPTS / (module + '.py')), *map(str, args)],
                              cwd=self.root, capture_output=True, text=True, timeout=10)

    def compare(self):
        return self.run_cli('report_catalog_diff', *self.paths('old'), *self.paths('new'))

    def success(self):
        result = self.compare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        self.assertEqual(len(result.stdout.splitlines()), 1)
        return json.loads(result.stdout)

    def rejected(self, *messages):
        result = self.compare()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '', 'invalid comparison must not emit a partial result')
        self.assertNotIn('Traceback', result.stderr)
        for message in messages:
            self.assertIn(message, result.stderr)

    def update(self, side, name, mutate):
        path = self.packs[side][name]
        doc = json.loads(path.read_bytes())
        mutate(doc)
        path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        if name != 'catalog':
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.update(side, 'catalog', lambda old: old.update({name + 'Sha256': digest}))

    def version_of_old(self, **identity):
        for name in NAMES:
            shutil.copyfile(self.packs['old'][name], self.packs['new'][name])
            self.update('new', name, lambda doc: doc.update(identity))
        self.update('new', 'catalog', lambda doc: [row.update(identity) for row in doc['cells']])

    @staticmethod
    def cell(doc, row_code):
        return next(row for row in doc['cells'] if row['rowCode'] == row_code)

    def test_documented_example_is_one_deterministic_read_only_comparison(self):
        def snapshot():
            return {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}

        initial = snapshot()
        result = self.success()
        repeated = self.compare()
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(repeated.stdout, json.dumps(result, sort_keys=True, ensure_ascii=True) + '\n')
        self.assertEqual(snapshot(), initial)
        self.assertEqual(result['basis'], 'coordinate-and-declared-metadata-only')
        self.assertEqual(result['formCode'], 'INTERNAL-SYNTHETIC')
        self.assertEqual(result['counts'], {'added': 1, 'removed': 1, 'changed': 4, 'unchanged': 1})
        # Even reusing the same indicator, "01" -> "001" is not a matched coordinate.
        self.assertEqual([row['rowCode'] for row in result['added']], ['001'])
        self.assertEqual([row['rowCode'] for row in result['removed']], ['01'])
        self.assertEqual([row['rowCode'] for row in result['changed']], ['1', 'ACTIVE', 'OUTSIDE', 'PLAN'])
        first, active, outside, plan = result['changed']
        self.assertEqual(first['changes'], {'linkedReferenceDescriptions': ['sourceFields']})
        self.assertEqual(active['changes'], {'definition': ['aggregation'], 'referenceLinks': ['testCaseIds'],
                                             'stage': ['implementationStatus']})
        self.assertEqual(outside['changes'], {'applicability': ['applicability'], 'justification': ['reason'],
                                              'presentation': ['label'], 'stage': ['implementationStatus']})
        self.assertEqual(outside['before'], {'applicability': 'notApplicable', 'implementationStatus': 'notApplicable'})
        self.assertEqual(outside['after'], {'applicability': 'applicable', 'implementationStatus': 'unmapped'})
        self.assertEqual(plan['changes'], {'justification': ['reason']})
        self.assertEqual(result['inventoryProvenanceChangedFields'], ['description'])
        self.assertEqual(result['referenceIndexChanges']['sourceFields'],
                         {'added': 0, 'removed': 0, 'descriptionChanged': 1})
        self.assertEqual(result['referenceIndexChanges']['testCaseIds'],
                         {'added': 1, 'removed': 0, 'descriptionChanged': 0})
        for side, version, denominator, numerators in [('old', 'demo-v1', 4, (3, 2, 1)),
                                                        ('new', 'demo-v2', 5, (3, 3, 1))]:
            pack = result[side]
            self.assertEqual(pack['formVersion'], version)
            checked = self.run_cli('report_catalog', *self.paths(side))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertEqual(pack, json.loads(checked.stdout))
            for name, path in self.packs[side].items():
                self.assertEqual(pack[name + 'Sha256'], hashlib.sha256(initial[path.relative_to(self.root)]).hexdigest())
            self.assertEqual(pack['coverage'], {
                stage: {'numerator': n, 'denominator': denominator, 'ratio': n / denominator}
                for stage, n in zip(('mapped', 'implemented', 'verified'), numerators)})

    def test_plain_field_names_and_stable_codes_instead_of_raw_text(self):
        self.version_of_old(formVersion='opaque')
        secret_marker = 'SYNTHETIC-NOT-FOR-STDOUT'
        self.update('new', 'inventory', lambda d: d['provenance'].update(description=secret_marker))
        self.update('new', 'references', lambda d: d['dataOwnerRoles'].update({'demo-editor': secret_marker}))
        self.update('new', 'catalog', lambda d: self.cell(d, 'PLAN').update(
            label=secret_marker, reason=secret_marker, inclusionExclusion=secret_marker, indicatorId=secret_marker))
        result = self.success()
        self.assertNotIn(secret_marker, json.dumps(result))
        plan = next(row for row in result['changed'] if row['rowCode'] == 'PLAN')
        self.assertEqual(plan['changes'], {'definition': ['inclusionExclusion', 'indicatorId'],
                                          'justification': ['reason'], 'presentation': ['label']})

    def test_key_order_cell_order_and_reference_set_order_do_not_count_as_drift(self):
        self.version_of_old(formVersion='000')
        for name in ('inventory', 'catalog'):
            self.update('new', name, lambda doc: doc['cells'].reverse())
        self.update('new', 'references', lambda d: d.update(sourceFields=dict(reversed(d['sourceFields'].items()))))
        self.update('new', 'catalog', lambda d: self.cell(d, 'ACTIVE')['sourceFields'].reverse())
        result = self.success()
        self.assertEqual(result['new']['formVersion'], '000')  # no ordering requirement
        self.assertNotEqual(result['old']['referencesSha256'], result['new']['referencesSha256'])
        self.assertEqual(result['old']['coverage'], result['new']['coverage'])
        self.assertEqual(result['counts'], {'added': 0, 'removed': 0, 'changed': 0, 'unchanged': 6})
        self.assertEqual(result['changed'], [])
        self.assertTrue(all(all(value == 0 for value in change.values())
                            for change in result['referenceIndexChanges'].values()))

    def test_full_coordinate_including_section_and_column(self):
        self.version_of_old(formVersion='different')
        for name in ('inventory', 'catalog'):
            self.update('new', name, lambda d: self.cell(d, '01').update(section='OTHER'))
            self.update('new', name, lambda d: self.cell(d, '1').update(columnCode='ALTERNATE'))
        result = self.success()
        self.assertEqual([(row['section'], row['rowCode'], row['columnCode']) for row in result['added']],
                         [('DEMO', '1', 'ALTERNATE'), ('OTHER', '01', 'TOY')])
        self.assertEqual([row['rowCode'] for row in result['removed']], ['01', '1'])
        self.assertEqual(result['changed'], [])

    def test_empty_applicable_denominator_and_distinct_exclusion_kinds(self):
        self.version_of_old(formVersion='excluded')
        for name in ('inventory', 'catalog'):
            def exclude(doc):
                row = self.cell(doc, 'CLOSED')
                row.update(applicability='notApplicable', reason='Synthetic respondent restriction.')
                doc['cells'] = [row]
            self.update('new', name, exclude)
        result = self.success()
        self.assertEqual((result['old']['applicable'], result['old']['closed']), (4, 1))
        self.assertEqual((result['new']['applicable'], result['new']['closed'], result['new']['notApplicable']), (0, 0, 1))
        self.assertEqual(result['changed'][0]['changes'],
                         {'applicability': ['applicability'], 'justification': ['reason']})
        self.assertTrue(all(metric == {'numerator': 0, 'denominator': 0, 'ratio': None}
                            for metric in result['new']['coverage'].values()))

    def test_unused_index_entry_changes_do_not_claim_cell_drift(self):
        self.update('old', 'references', lambda d: d['testCaseIds'].update({'unused-test': 'Old synthetic case.'}))
        self.update('new', 'references', lambda d: d['testCaseIds'].update({'unused-test': 'Edited synthetic case.'}))
        self.update('old', 'references', lambda d: d['testCaseIds'].update({'retired-test': 'Removed toy case.'}))
        result = self.success()
        self.assertEqual(result['counts']['changed'], 4)
        self.assertEqual(result['referenceIndexChanges']['testCaseIds'],
                         {'added': 1, 'removed': 1, 'descriptionChanged': 1})
        self.assertTrue(all('testCaseIds' not in row['changes'].get('linkedReferenceDescriptions', [])
                            for row in result['changed']))

    def test_changed_description_and_link_set_can_share_an_evidence_field(self):
        self.version_of_old(formVersion='different')
        self.update('new', 'references', lambda d: d['sourceFields'].update({'toy.id': 'Revised toy ID.'}))
        self.update('new', 'catalog', lambda d: self.cell(d, 'ACTIVE').update(sourceFields=['toy.id']))
        result = self.success()
        active = next(row for row in result['changed'] if row['rowCode'] == 'ACTIVE')
        self.assertEqual(active['changes'], {'referenceLinks': ['sourceFields'],
                                             'linkedReferenceDescriptions': ['sourceFields']})

    def test_bad_version_pack_never_prints_the_other_side_result(self):
        for side in ('old', 'new'):
            for name in ('inventory', 'references'):
                with self.subTest(side=side, name=name):
                    self.reset()
                    with self.packs[side][name].open('ab') as stream:
                        stream.write(b'\n')
                    self.rejected(side + ' pack', name + 'Sha256')
            self.reset()
            self.update(side, 'inventory', lambda d: d['cells'].append(d['cells'][0].copy()))
            self.rejected(side + ' pack', 'duplicate coordinate')
            self.reset()
            self.update(side, 'catalog', lambda d: d['cells'][0].update(testCaseIds=['unknown-toy-test']))
            self.rejected(side + ' pack', 'unknown reference')
            self.reset()
            self.packs[side]['inventory'].unlink()
            self.rejected(side + ' pack', 'inventory.json')

    def test_exact_form_code_and_distinct_versions_required(self):
        self.version_of_old(formVersion='unique-version', formCode='internal-synthetic')
        self.rejected('same formCode')
        self.version_of_old(formVersion='demo-v1')
        self.rejected('distinct formVersion')

    def test_schema_fields_are_classified_exactly_once(self):
        fields = [field for group in report_catalog_diff.GROUPS.values() for field in group]
        fields += list(report_catalog_diff.REF_INDEX)
        self.assertCountEqual(fields, (CELL | {'reason'}) - set(COORD) - {'formCode', 'formVersion'})

    def test_inputs_opened_only_once_in_binary_read_mode(self):
        with patch.object(Path, 'open', autospec=True, side_effect=Path.open) as opened:
            result = report_catalog_diff.compare(self.paths('old'), self.paths('new'))
        self.assertEqual([call.args for call in opened.call_args_list],
                         [(path, 'rb') for side in ('old', 'new') for path in self.paths(side)])
        self.assertEqual(result['counts']['added'], 1)


if __name__ == '__main__':
    unittest.main()
