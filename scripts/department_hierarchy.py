"""Diagnose the complete native department parent forest on an isolated restore."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as snapshot


BASIS = 'internal-core-native-department-hierarchy-v1'
SQL = Path(__file__).with_suffix('.sql')
MAX_NODES = 10_000
MAX_DEPTH = 2_048  # Maximum distinct nodes followed from any one department.
MAX_REPLY = 512 * 1024  # SQL emits at most two signed int8 strings per row.
SQL_BLOCKERS = {'snapshot_not_admitted', 'department_inventory_limit'}


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, 'CORE department hierarchy unavailable: invalid_arguments\n')


def edge_inventory(raw):
    def unique(pairs):
        document = dict(pairs)
        if len(document) != len(pairs):
            raise ValueError('duplicate response key')
        return document

    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_REPLY:
        raise snapshot.Refused('unexpected_snapshot_response')
    try:
        document = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise snapshot.Refused('unexpected_snapshot_response') from None
    if not isinstance(document, dict):
        raise snapshot.Refused('unexpected_snapshot_response')
    if document.keys() == {'blockers'}:
        issues = document['blockers']
        if isinstance(issues, list) and len(issues) == 1 and isinstance(issues[0], str) and issues[0] in SQL_BLOCKERS:
            raise snapshot.Refused(issues[0])
    if document.keys() != {'edges'} or not isinstance(document['edges'], list):
        raise snapshot.Refused('unexpected_snapshot_response')
    rows = document['edges']
    if not rows:
        raise snapshot.Refused('empty_department_inventory')
    if len(rows) > MAX_NODES:
        raise snapshot.Refused('department_inventory_limit')

    def checked(value):
        if type(value) is str:
            try:
                return snapshot.exact_id(value)
            except argparse.ArgumentTypeError:
                pass
        raise snapshot.Refused('malformed_department_edge')

    parents = {}
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise snapshot.Refused('malformed_department_edge')
        identity = checked(row[0])
        if identity in parents:
            raise snapshot.Refused('malformed_department_edge')
        parents[identity] = None if row[1] is None else checked(row[1])
    return parents


def classify(parents):
    # Each node belongs to one terminal kind and is finalized once. A trail
    # tracks local repeats; memoized lengths make the depth gate independent
    # of iteration order, including paths that enter a previously seen cycle.
    final = {}
    self_cycles = multi_cycles = cycle_nodes = 0
    for start in parents:
        if start in final:
            continue
        trail, positions = [], {}
        node = start
        while node not in final and node not in positions:
            if node not in parents:
                kind, depth = 'broken', 0
                break
            positions[node] = len(trail)
            trail.append(node)
            if len(trail) > MAX_DEPTH:
                raise snapshot.Refused('department_depth_limit')
            node = parents[node]
            if node is None:
                kind, depth = 'rooted', 0
                break
        else:
            if node in final:
                kind, depth = final[node]
            else:
                begin = positions[node]
                circuit = trail[begin:]
                kind, depth = 'cycle', len(circuit)
                self_cycles += int(depth == 1)
                multi_cycles += int(depth > 1)
                cycle_nodes += depth
                final.update((member, (kind, depth)) for member in circuit)
                del trail[begin:]
        for member in reversed(trail):
            depth += 1
            if depth > MAX_DEPTH:
                raise snapshot.Refused('department_depth_limit')
            final[member] = kind, depth

    counts = Counter(kind for kind, _ in final.values())
    return {
        'basis': BASIS,
        'status': 'valid_forest' if counts['rooted'] == len(parents) else 'invalid_hierarchy',
        'departments': len(parents),
        'roots': sum(parent is None for parent in parents.values()),
        'rootReachable': counts['rooted'],
        'brokenParentEdges': sum(parent is not None and parent not in parents for parent in parents.values()),
        'brokenReachable': counts['broken'],
        'selfCycles': self_cycles,
        'multiNodeCycles': multi_cycles,
        'cycleNodes': cycle_nodes,
        'cycleReachable': counts['cycle'],
    }


def check(args):
    raw, _ = snapshot.run_fixed_query(args, SQL, [('max_nodes', str(MAX_NODES))])
    return classify(edge_inventory(raw))


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    snapshot.add_local_snapshot_arguments(parser)
    args = parser.parse_args(argv)
    try:
        result = check(args)
    except snapshot.Refused as exc:
        print(f'CORE department hierarchy unavailable: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
    return 0 if result['status'] == 'valid_forest' else 3


if __name__ == '__main__':
    sys.exit(main())
