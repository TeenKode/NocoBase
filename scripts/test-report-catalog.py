"""Run the same offline CLI as the operator, with explicitly synthetic metadata."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / 'examples' / 'report-catalog'
CLI = ROOT / 'scripts' / 'report_catalog.py'
NAMES = ('catalog', 'inventory', 'references')


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.paths = {name: self.dir / f'{name}.json' for name in NAMES}
        self.reset()

    def reset(self):
        for dest in self.paths.values():
            shutil.copyfile(EXAMPLE / dest.name, dest)

    def call(self):
        return subprocess.run([sys.executable, str(CLI), *(str(self.paths[n]) for n in NAMES)],
                              cwd=self.dir, text=True, capture_output=True, timeout=5)

    def success(self):
        result = self.call()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        return json.loads(result.stdout)

    def rejected(self, text):
        result = self.call()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '', 'invalid catalog must not emit any coverage')
        self.assertIn(text, result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def change(self, name, mutate, *, repin=True):
        path = self.paths[name]
        document = json.loads(path.read_bytes())
        mutate(document)
        path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        if name != 'catalog' and repin:
            pin = hashlib.sha256(path.read_bytes()).hexdigest()
            self.change('catalog', lambda c: c.update({name + 'Sha256': pin}))

    def test_example_through_cli_read_only_and_deterministic(self):
        def files():
            return {p.name: p.read_bytes() for p in self.dir.iterdir()}
        initial = files()
        result = self.success()
        self.assertEqual(self.success(), result)
        self.assertEqual(files(), initial)
        for name in NAMES:
            self.assertEqual(result[name + 'Sha256'], hashlib.sha256(initial[name + '.json']).hexdigest())
        self.assertEqual((result['formCode'], result['formVersion'], result['inventoryKind'], result['basis']),
                         ('INTERNAL-SYNTHETIC', 'demo-v1', 'synthetic', 'declared-catalog-status-only'))
        self.assertEqual((result['total'], result['applicable'], result['notApplicable'], result['closed']), (6, 4, 1, 1))
        self.assertEqual(result['coverage'], {
            name: {'numerator': n, 'denominator': 4, 'ratio': n / 4} for name, n in
            [('mapped', 3), ('implemented', 2), ('verified', 1)]})

    def test_coordinate_set_not_inferred_from_catalog(self):
        for name, op, error in [
            ('catalog', lambda cells: cells.pop(), 'missing 1'),  # even a closed cell must have a row
            ('inventory', lambda cells: cells.pop(), 'extra 1'),
            ('catalog', lambda cells: cells[0].update(rowCode='X'), 'extra 1'),
            ('catalog', lambda cells: cells.append(cells[0]), 'duplicate coordinate'),
            ('inventory', lambda cells: cells.append(cells[0]), 'duplicate coordinate'),
            ('catalog', lambda cells: cells.clear(), 'nonempty cell list'),
            ('inventory', lambda cells: cells.clear(), 'nonempty cell list'),
            ('inventory', lambda cells: cells[0].update(rowCode=1), 'nonblank string'),
            ('catalog', lambda cells: cells[0].update(rowCode=' 01'), 'outer whitespace'),
        ]:
            with self.subTest(file=name, error=error):
                self.reset()
                self.change(name, lambda d: op(d['cells']))
                self.rejected(error)

    def test_exact_raw_digest_binding_and_separate_version_checks(self):
        for name in ('inventory', 'references'):
            with self.subTest(name=name):
                self.reset()
                with self.paths[name].open('ab') as out:
                    out.write(b'\n')  # same parsed content, not the same source bytes
                self.rejected(name + 'Sha256')
                self.reset()
                self.change(name, lambda d: d.update(formVersion='other'))
                self.rejected('formCode/formVersion')
        self.reset()
        self.change('catalog', lambda d: d['cells'][0].update(formCode='OTHER'))
        self.rejected('formCode/formVersion')

    def test_status_not_a_way_to_shrink_denominator(self):
        for name, index, changes, error in [
            ('catalog', 0, {'implementationStatus': 'complete'}, 'unknown implementationStatus'),
            ('catalog', 0, {'implementationStatus': 'notApplicable', 'reason': 'Skip it.'}, 'contradicts'),
            ('catalog', 0, {'applicability': 'notApplicable', 'implementationStatus': 'notApplicable',
                            'reason': 'Skip it.'}, 'independent inventory'),
            ('inventory', 0, {'applicability': 'unknown'}, 'expected applicable, notApplicable or closed'),
            ('inventory', 0, {'reason': 'Skip it.'}, 'unexpected keys'),
            ('catalog', -1, {'reason': ' '}, '.reason'),
            ('inventory', -1, {'reason': ' '}, '.reason'),
            ('catalog', -3, {'reason': ''}, '.reason'),
            ('catalog', -1, {'reason': 'Different.'}, 'exclusion reason differs'),
            ('catalog', -1, {'applicability': 'notApplicable'}, 'independent inventory'),
            ('catalog', 0, {'reason': 'Still blocked.'}, 'outstanding blocker'),
            ('catalog', -1, {'normativeReference': None}, '.normativeReference'),
        ]:
            with self.subTest(file=name, changes=changes):
                self.reset()
                self.change(name, lambda d: d['cells'][index].update(changes))
                self.rejected(error)

    def test_known_typed_references_and_stage_evidence(self):
        for field, bad in [('sourceFields', []), ('testCaseIds', []), ('validationRuleIds', []),
                           ('sourceFields', ['missing']), ('validationRuleIds', ['missing']),
                           ('testCaseIds', ['missing']), ('dataOwnerRole', 'missing'),
                           ('normativeReference', 'missing'), ('sourceFields', 'toy.id'),
                           ('testCaseIds', ['demo-three-records'] * 2),
                           ('validationRuleIds', [{}]), ('indicatorId', None), ('rounding', ' '),
                           ('valueType', 'arbitrary-code'), ('nullPolicy', 0)]:
            with self.subTest(field=field, bad=bad):
                self.reset()
                self.change('catalog', lambda d: d['cells'][0].update({field: bad}))
                self.rejected(field)
        self.reset()
        self.change('catalog', lambda d: d['cells'][1].update(testCaseIds=[]))  # implemented, not verified
        self.rejected('testCaseIds')
        self.reset()
        self.change('references', lambda d: d['dataOwnerRoles'].update({'demo-editor': '  '}))
        self.rejected('references.dataOwnerRoles')
        self.reset()
        self.change('references', lambda d: d['testCaseIds'].clear())  # a repinned but incomplete index
        self.rejected('unknown reference')

    def test_all_excluded_and_all_pending_are_different(self):
        for name in ('catalog', 'inventory'):
            self.change(name, lambda d: d.update(cells=[d['cells'][-1]]))
        result = self.success()
        self.assertEqual(result['applicable'], 0)
        self.assertEqual((result['notApplicable'], result['closed']), (0, 1))
        self.assertEqual(list(result['coverage'].values()), [{'numerator': 0, 'denominator': 0, 'ratio': None}] * 3)
        self.reset()
        for name in ('catalog', 'inventory'):
            self.change(name, lambda d: d.update(cells=[d['cells'][-3]]))
        result = self.success()
        self.assertEqual(list(result['coverage'].values()), [{'numerator': 0, 'denominator': 1, 'ratio': 0}] * 3)

    def test_coordinates_and_not_indicator_ids_identify_cells(self):
        def repeat_at_second_coordinate(catalog):
            original, other = catalog['cells'][:2]
            catalog['cells'][1] = dict(original, rowCode=other['rowCode'])
            catalog['cells'].reverse()
        self.change('catalog', repeat_at_second_coordinate)
        self.assertEqual(self.success()['coverage']['verified']['numerator'], 2)

    def test_indicator_definition_conflicts_without_forcing_unique_ids(self):
        for field, value in [('unit', 'руб.'), ('valueType', 'decimal')]:
            with self.subTest(field=field):
                self.reset()
                self.change('catalog', lambda d: d['cells'][1].update(
                    indicatorId=d['cells'][0]['indicatorId'], **{field: value}))
                self.rejected('conflicting indicator definition')

    def test_unknown_keys_missing_keys_and_malformed_files_fail_closed(self):
        for op, message in [
            (lambda d: d['cells'][0].pop('aggregation'), 'aggregation'),
            (lambda d: d['cells'][0].update(formula='not executed'), 'unexpected keys'),
            (lambda d: d.update(schemaVersion=True), 'schemaVersion'),
        ]:
            with self.subTest(error=message):
                self.reset()
                self.change('catalog', op)
                self.rejected(message)
        for body, text in [(b'{"x":1,"x":2}', 'duplicate JSON key'), (b'{"x":NaN}', 'not a JSON number'),
                           (b'{} trailing', 'invalid UTF-8 JSON'), (b'\xff', 'invalid UTF-8 JSON'),
                           (b'[]', 'JSON object')]:
            with self.subTest(body=body):
                self.paths['catalog'].write_bytes(body)
                self.rejected(text)
        self.reset()
        self.paths['inventory'].unlink()
        self.rejected('inventory.json')


if __name__ == '__main__':
    unittest.main()
