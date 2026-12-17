"""Compare two independently validated, local REP-02 catalog packs."""
import argparse
import json
from pathlib import Path
import sys

# The standalone CLI must not write project files, including a module cache.
if __name__ == '__main__':
    sys.dont_write_bytecode = True

from report_catalog import COORD, DESCRIPTIONS, INDEXES, LIST_REFS, validate_pack


REF_INDEX = {name: name for name in LIST_REFS} | {
    'dataOwnerRole': 'dataOwnerRoles',
    'normativeReference': 'normativeReferences',
}
GROUPS = {
    'definition': DESCRIPTIONS | {'indicatorId', 'valueType'},
    'presentation': {'label'},
    'applicability': {'applicability'},
    'stage': {'implementationStatus'},
    'justification': {'reason'},
}
INPUTS = ('catalog', 'inventory', 'references')


def read_side(side, paths):
    try:
        return validate_pack(*paths)
    except (OSError, ValueError) as exc:
        raise ValueError(f'{side} pack: {exc}') from exc


def state(row):
    return {field: row[field] for field in ('applicability', 'implementationStatus')}


def coordinate(coord):
    return dict(zip(COORD, coord))


def changed_fields(before, after, fields):
    return sorted(field for field in fields if before.get(field) != after.get(field))


def linked_ids(row, field):
    if field in LIST_REFS:
        return set(row[field])
    value = row[field]
    return set() if value is None else {value}


def cell_changes(before, after, updated_descriptions):
    groups = {name: changed_fields(before, after, fields) for name, fields in GROUPS.items()}
    links, descriptions = [], []
    for field, index in sorted(REF_INDEX.items()):
        old_ids, new_ids = linked_ids(before, field), linked_ids(after, field)
        if old_ids != new_ids:
            links.append(field)
        if old_ids & new_ids & updated_descriptions[index]:
            descriptions.append(field)
    groups.update(referenceLinks=links, linkedReferenceDescriptions=descriptions)
    return {name: fields for name, fields in groups.items() if fields}


def compare(old_paths, new_paths):
    old, new = read_side('old', old_paths), read_side('new', new_paths)
    if old.summary['formCode'] != new.summary['formCode']:
        raise ValueError('expected the same formCode in both packs')
    if old.summary['formVersion'] == new.summary['formVersion']:
        raise ValueError('expected distinct formVersion values')

    updated_descriptions, reference_changes = {}, {}
    for index in sorted(INDEXES):
        before, after = old.references[index], new.references[index]
        edited = {identifier for identifier in before.keys() & after.keys()
                  if before[identifier] != after[identifier]}
        updated_descriptions[index] = edited
        reference_changes[index] = {'added': len(after.keys() - before.keys()),
                                    'removed': len(before.keys() - after.keys()),
                                    'descriptionChanged': len(edited)}

    added = [coordinate(k) | state(new.cells[k]) for k in sorted(new.cells.keys() - old.cells.keys())]
    removed = [coordinate(k) | state(old.cells[k]) for k in sorted(old.cells.keys() - new.cells.keys())]
    common = old.cells.keys() & new.cells.keys()
    changed = []
    for k in sorted(common):
        before, after = old.cells[k], new.cells[k]
        groups = cell_changes(before, after, updated_descriptions)
        if groups:
            changed.append(coordinate(k) | {'before': state(before), 'after': state(after), 'changes': groups})

    return {'schemaVersion': 1, 'basis': 'coordinate-and-declared-metadata-only',
            'formCode': old.summary['formCode'],
            'old': old.summary, 'new': new.summary,
            'counts': {'added': len(added), 'removed': len(removed), 'changed': len(changed),
                       'unchanged': len(common) - len(changed)},
            'added': added, 'removed': removed, 'changed': changed,
            'referenceIndexChanges': reference_changes,
            'inventoryProvenanceChangedFields': changed_fields(old.provenance, new.provenance, old.provenance.keys())}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ('old', 'new'):
        for name in INPUTS:
            parser.add_argument(f'{side}_{name}', type=Path, help=f'{side} local {name} JSON (UTF-8)')
    args = parser.parse_args(argv)
    old, new = ([getattr(args, f'{side}_{name}') for name in INPUTS] for side in ('old', 'new'))
    try:
        result = compare(old, new)
    except ValueError as exc:
        print(f'Invalid report catalog comparison: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, allow_nan=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
