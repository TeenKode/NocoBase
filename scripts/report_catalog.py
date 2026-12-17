"""Check one offline report catalog against independent, version-bound metadata."""
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sys


IDENTITY = {'schemaVersion', 'formCode', 'formVersion'}
COORD = ('section', 'rowCode', 'columnCode')
LIST_REFS = {'sourceFields', 'validationRuleIds', 'testCaseIds'}
INDEXES = LIST_REFS | {'dataOwnerRoles', 'normativeReferences'}
DESCRIPTIONS = {'unit', 'referenceDateRule', 'periodRule', 'respondentScopeRule',
                'inclusionExclusion', 'aggregation', 'rounding', 'nullPolicy'}
CELL = ({'formCode', 'formVersion', 'indicatorId', 'label', 'valueType', 'applicability',
         'implementationStatus', 'normativeReference', 'dataOwnerRole'}
        | set(COORD) | LIST_REFS | DESCRIPTIONS)
STAGES = ('unmapped', 'mapped', 'implemented', 'verified')
VALUE_TYPES = {'integer', 'decimal', 'boolean', 'text', 'date'}
MAX_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class ValidatedPack:
    cells: dict
    references: dict
    provenance: dict
    summary: dict


def fail(where, message):
    raise ValueError(f'{where}: {message}')


def shape(value, required, where, *, optional=()):
    if not isinstance(value, dict):
        fail(where, 'expected a JSON object')
    missing = sorted(required - value.keys())
    unknown = sorted(value.keys() - (required | set(optional)))
    if missing or unknown:
        fail(where, f'missing keys {missing!r}; unexpected keys {unknown!r}')


def string(value, where):
    if not isinstance(value, str) or not value.strip():
        fail(where, 'expected a nonblank string')
    return value


def key(value, where):
    string(value, where)
    if value != value.strip() or not value.isprintable():
        fail(where, 'identifier must not contain control characters or outer whitespace')
    return value


def load(path):
    """Hash the same bytes that were parsed; no second open or metadata-supplied paths."""
    def pairs(items):
        result = {}
        for name, value in items:
            if name in result:
                fail(str(path), f'duplicate JSON key {name!r}')
            result[name] = value
        return result

    def invalid_number(token):
        fail(str(path), f'{token} is not a JSON number')

    with path.open('rb') as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        fail(str(path), 'input exceeds 32 MiB')
    try:
        value = json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_constant=invalid_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        fail(str(path), f'invalid UTF-8 JSON ({exc})')
    return value, hashlib.sha256(data).hexdigest()


def identity(document, where):
    if type(document['schemaVersion']) is not int or document['schemaVersion'] != 1:
        fail(where, 'unknown schemaVersion (expected integer 1)')
    return tuple(key(document[name], f'{where}.{name}') for name in ('formCode', 'formVersion'))


def indexed(rows, where):
    if not isinstance(rows, list) or not rows:
        fail(where, 'expected a nonempty cell list')
    result = {}
    for i, row in enumerate(rows):
        loc = f'{where}[{i}]'
        if not isinstance(row, dict):
            fail(loc, 'expected a cell object')
        coord = tuple(key(row.get(name), f'{loc}.{name}') for name in COORD)
        if coord in result:
            fail(loc, f'duplicate coordinate {coord!r}')
        result[coord] = row
    return result


def applicability(value, where):
    if value not in ('applicable', 'notApplicable', 'closed'):
        fail(where, 'expected applicable, notApplicable or closed')


def reference(value, index, where):
    if key(value, where) not in index:
        fail(where, f'unknown reference {value!r}')


def check_cell(row, inventory_row, refs, form, where):
    shape(row, CELL, where, optional={'reason'})
    if (row['formCode'], row['formVersion']) != form:
        fail(where, 'formCode/formVersion differs from document')
    applicability(row['applicability'], where + '.applicability')
    if row['applicability'] != inventory_row['applicability']:
        fail(where, 'applicability differs from independent inventory')
    status = row['implementationStatus']
    if status not in (*STAGES, 'notApplicable'):
        fail(where, 'unknown implementationStatus')
    if (status == 'notApplicable') != (row['applicability'] != 'applicable'):
        fail(where, 'implementationStatus contradicts applicability')
    if status in ('unmapped', 'notApplicable') or 'reason' in row:
        string(row.get('reason'), where + '.reason')
    if status == 'notApplicable' and row['reason'] != inventory_row['reason']:
        fail(where + '.reason', 'exclusion reason differs from independent inventory')
    if 'normativeReference' in inventory_row and row['normativeReference'] != inventory_row['normativeReference']:
        fail(where + '.normativeReference', 'exclusion reference differs from independent inventory')
    if status == 'verified' and 'reason' in row:
        fail(where, 'verified cell cannot have an outstanding blocker')

    mapped = status in STAGES[1:]
    implemented = status in STAGES[2:]
    string(row['label'], where + '.label')
    if mapped or row['indicatorId'] is not None:
        key(row['indicatorId'], where + '.indicatorId')
    if mapped or row['valueType'] is not None:
        if key(row['valueType'], where + '.valueType') not in VALUE_TYPES:
            fail(where + '.valueType', 'unsupported scalar type')
    for name in sorted(DESCRIPTIONS):
        if mapped or row[name] is not None:
            string(row[name], f'{where}.{name}')

    for name, index, required in (('dataOwnerRole', 'dataOwnerRoles', mapped),
                                  ('normativeReference', 'normativeReferences', mapped or status == 'notApplicable')):
        if required or row[name] is not None:
            reference(row[name], refs[index], f'{where}.{name}')
    for name in sorted(LIST_REFS):
        items = row[name]
        required = mapped if name == 'sourceFields' else implemented
        if not isinstance(items, list) or (required and not items):
            fail(where + '.' + name, 'expected a nonempty list' if required else 'expected a list')
        for item in items:
            reference(item, refs[name], f'{where}.{name}')
        if len(set(items)) != len(items):
            fail(where + '.' + name, 'duplicate reference')
    return status


def validate_pack(catalog_path, inventory_path, references_path):
    """Return parsed data and the coverage summary from the same validated bytes."""
    catalog, catalog_digest = load(catalog_path)
    inventory, inventory_digest = load(inventory_path)
    refs, references_digest = load(references_path)
    shape(catalog, IDENTITY | {'inventorySha256', 'referencesSha256', 'cells'}, 'catalog')
    shape(inventory, IDENTITY | {'provenance', 'cells'}, 'inventory')
    shape(refs, IDENTITY | INDEXES, 'references')
    form = identity(catalog, 'catalog')
    for name, doc in [('inventory', inventory), ('references', refs)]:
        if identity(doc, name) != form:
            fail(name, 'formCode/formVersion differs from catalog')
    for field, actual in [('inventorySha256', inventory_digest), ('referencesSha256', references_digest)]:
        if catalog[field] != actual:
            fail('catalog.' + field, 'does not match SHA-256 of supplied bytes')
    provenance = inventory['provenance']
    shape(provenance, {'kind', 'description'}, 'inventory.provenance')
    if provenance['kind'] not in ('synthetic', 'working'):
        fail('inventory.provenance.kind', 'expected synthetic or working (not official approval)')
    string(provenance['description'], 'inventory.provenance.description')
    for name in sorted(INDEXES):
        if not isinstance(refs[name], dict):
            fail('references.' + name, 'expected an ID-to-description object')
        for identifier, description in refs[name].items():
            key(identifier, f'references.{name}')
            string(description, f'references.{name}.{identifier}')

    expected = indexed(inventory['cells'], 'inventory.cells')
    actual = indexed(catalog['cells'], 'catalog.cells')
    for coord, row in expected.items():
        where = f'inventory.cells{coord!r}'
        applicability(row.get('applicability'), where + '.applicability')
        required = set(COORD) | {'applicability'}
        if row['applicability'] != 'applicable':
            shape(row, required | {'reason', 'normativeReference'}, where)
            string(row['reason'], where + '.reason')
            reference(row['normativeReference'], refs['normativeReferences'], where + '.normativeReference')
        else:
            shape(row, required, where)
    if expected.keys() != actual.keys():
        missing, extra = expected.keys() - actual.keys(), actual.keys() - expected.keys()
        fail('catalog.cells', f'missing {len(missing)} {sorted(missing)[:5]!r}; '
                             f'extra {len(extra)} {sorted(extra)[:5]!r}')
    counts, definitions = Counter(), {}
    for coord in sorted(expected):
        row = actual[coord]
        where = f'catalog.cells{coord!r}'
        counts[check_cell(row, expected[coord], refs, form, where)] += 1
        # Reuse across coordinates is valid, but the known unit and scalar
        # type of one semantic indicator must not silently change.
        if row['indicatorId'] is not None:
            known = definitions.setdefault(row['indicatorId'], {})
            for field in ('unit', 'valueType'):
                if row[field] is None:
                    continue
                value, first = known.setdefault(field, (row[field], coord))
                if row[field] != value:
                    fail(f'{where}.{field}', f'conflicting indicator definition at {first!r}')
    classes = Counter(row['applicability'] for row in expected.values())
    denominator = classes['applicable']
    metrics = {}
    for stage, name in enumerate(STAGES[1:], start=1):
        n = sum(counts[s] for s in STAGES[stage:])
        metrics[name] = {'numerator': n, 'denominator': denominator, 'ratio': n / denominator if denominator else None}
    summary = {'formCode': form[0], 'formVersion': form[1], 'inventoryKind': provenance['kind'],
               'catalogSha256': catalog_digest, 'inventorySha256': inventory_digest, 'referencesSha256': references_digest,
               'basis': 'declared-catalog-status-only', 'total': len(expected), 'applicable': denominator,
               'notApplicable': classes['notApplicable'], 'closed': classes['closed'], 'coverage': metrics}
    return ValidatedPack(actual, {name: refs[name] for name in INDEXES}, provenance, summary)


def coverage(catalog_path, inventory_path, references_path):
    return validate_pack(catalog_path, inventory_path, references_path).summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('catalog', 'inventory', 'references'):
        parser.add_argument(name, type=Path, help=f'local {name} JSON (UTF-8)')
    args = parser.parse_args(argv)
    try:
        result = coverage(args.catalog, args.inventory, args.references)
    except (ValueError, OSError) as exc:
        print(f'Invalid report catalog: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, allow_nan=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
