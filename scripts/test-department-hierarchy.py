"""Read-only department hierarchy command and privacy contract."""
from contextlib import redirect_stderr, redirect_stdout
import io
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import department_hierarchy as core


BASE = 'otkrytie_rehearsal_0123456789abcdef'
ARGS = ['--snapshot-db', BASE, '--local-endpoint', '127.0.0.1']
EDGE = ('9007199254740992', '9007199254740993', '9007199254740995')
MISSING = '9223372036854775807'
ROWS = [[EDGE[0], None], [EDGE[1], EDGE[0]], [EDGE[2], None],
        ['3', '3'], ['4', '3'], ['10', '11'], ['11', '12'], ['12', '10'], ['13', '12'],
        ['20', '21'], ['21', '20'], ['99', MISSING], ['98', '99']]
PRIVATE = 'synthetic-private-name-must-not-escape'


def blob(rows):
    return json.dumps({'edges': rows}).encode('ascii')


def exact(rows):
    return core.classify(core.edge_inventory(blob(rows)))


class Graph(unittest.TestCase):
    def test_singleton_and_multi_root_forest_preserve_exact_bigints(self):
        self.assertEqual(int(EDGE[1]), int(EDGE[0]) + 1)
        self.assertEqual(float(EDGE[0]), float(EDGE[1]))
        for rows, n, roots in (([[EDGE[0], None]], 1, 1), (ROWS[:3], 3, 2)):
            evidence = exact(rows)
            self.assertEqual(evidence, {
                'basis': core.BASIS, 'status': 'valid_forest', 'departments': n, 'roots': roots,
                'rootReachable': n, 'brokenParentEdges': 0, 'brokenReachable': 0, 'selfCycles': 0,
                'multiNodeCycles': 0, 'cycleNodes': 0, 'cycleReachable': 0,
            })

    def test_disconnected_failures_and_converging_tails_are_counted_once(self):
        expected = {
            'basis': core.BASIS, 'status': 'invalid_hierarchy', 'departments': 13, 'roots': 2,
            'rootReachable': 3, 'brokenParentEdges': 1, 'brokenReachable': 2, 'selfCycles': 1,
            'multiNodeCycles': 2, 'cycleNodes': 6, 'cycleReachable': 8,
        }
        for rows in (ROWS, ROWS[::-1], sorted(ROWS), ROWS[3:] + ROWS[:3]):
            self.assertEqual(exact(rows), expected)
        shared = exact([['1', MISSING], ['2', MISSING], ['3', '1'], ['4', '2']])
        self.assertEqual((shared['brokenParentEdges'], shared['brokenReachable'], shared['roots']), (2, 4, 0))

    def test_exhaustive_tiny_graphs_against_independent_walk_per_node(self):
        ids = ['1', '2', '3']
        for parents in product([None, *ids, MISSING], repeat=len(ids)):
            graph = dict(zip(ids, parents, strict=True))
            rooted = broken = affected = 0
            circuits = set()
            for node in ids:
                trail = []
                while node is not None and node in graph and node not in trail:
                    trail.append(node)
                    node = graph[node]
                if node is None:
                    rooted += 1
                elif node not in graph:
                    broken += 1
                else:
                    affected += 1
                    circuits.add(frozenset(trail[trail.index(node):]))
            actual = core.classify(graph)
            self.assertEqual((actual['rootReachable'], actual['brokenReachable'], actual['cycleReachable']),
                             (rooted, broken, affected))
            self.assertEqual((actual['cycleNodes'], actual['selfCycles'], actual['multiNodeCycles']),
                             (sum(map(len, circuits)), sum(len(c) == 1 for c in circuits), sum(len(c) > 1 for c in circuits)))

    def test_depth_boundary_memoized_terminal_and_disconnected_cycle(self):
        base = {str(i): str(i - 1) if i > 1 else None for i in range(1, core.MAX_DEPTH + 1)}
        self.assertEqual(core.classify(base)['rootReachable'], core.MAX_DEPTH)
        deep = {**base, str(core.MAX_DEPTH + 1): str(core.MAX_DEPTH)}
        for graph in (deep, dict(reversed(list(deep.items()))), {**deep, '1': '2'}):
            with self.assertRaisesRegex(core.snapshot.Refused, '^department_depth_limit$'):
                core.classify(graph)

    def test_malformed_truncated_duplicate_and_oversized_edges_refuse(self):
        for rows in ([[None, None]], [[1, None]], [['1', 1]], [['1', False]], [['1', '01']],
                     [['1', '0']], [['1', '-7']], [['1', '1e0']], [['1', '１２']],
                     [['9223372036854775808', None]], [['1', None], ['1', None]], [['1', None, PRIVATE]], [{}]):
            with self.subTest(rows=rows), self.assertRaisesRegex(core.snapshot.Refused, '^malformed_department_edge$'):
                core.edge_inventory(blob(rows))
        for raw in (b'', b'\xff', b'{"edges":[],"edges":[]}', b'{"edges":[', b'{"edges":[],"extra":0}',
                    b'{"edges":null}', b'{"blockers":["unsupported"]}', b' ' * (core.MAX_REPLY + 1)):
            with self.assertRaisesRegex(core.snapshot.Refused, '^unexpected_snapshot_response$'):
                core.edge_inventory(raw)
        with self.assertRaisesRegex(core.snapshot.Refused, '^empty_department_inventory$'):
            core.edge_inventory(blob([]))
        upper = [[str(2**63 - 1 - i), MISSING] for i in range(core.MAX_NODES)]
        self.assertEqual(len(core.edge_inventory(blob(upper))), core.MAX_NODES)
        with self.assertRaisesRegex(core.snapshot.Refused, '^department_inventory_limit$'):
            core.edge_inventory(blob(upper + [['1', None]]))


class Command(unittest.TestCase):
    def invoke(self, args, result=None):
        with patch.object(core.snapshot, 'run_fixed_query', return_value=(result, 'unpublished-fingerprint')) as run, \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            try:
                status = core.main(args)
            except SystemExit as exit_:
                status = exit_.code
        return status, out.getvalue(), err.getvalue(), run

    def test_result_is_deterministic_and_a_finding_is_nonzero_without_any_raw_keys(self):
        for rows, status in ((ROWS[:3], 0), (ROWS, 3)):
            observed, stdout, stderr, run = self.invoke(ARGS, blob(rows))
            self.assertEqual((observed, stderr), (status, ''))
            self.assertEqual(json.loads(stdout), exact(rows))
            self.assertEqual(stdout, self.invoke(ARGS, blob(rows[::-1]))[1])
            for private in (BASE, *EDGE, MISSING, 'fingerprint'):
                self.assertNotIn(private, stdout + stderr)
            call = run.call_args
            self.assertEqual(call.args[0].snapshot_db, BASE)
            self.assertEqual(call.args[1:], (core.SQL, [('max_nodes', '10000')]))

    def test_invalid_arguments_abort_before_query_without_echo(self):
        for argv in ([], ['--snapshot-db', 'otkrytie'], ['--snapshot-db', '=postgresql://localhost/x'],
                     ['--snapshot-db', 'otkrytie_rehearsal_0123456789abcdeF'],
                     [*ARGS, '--local-endpoint', 'example.invalid'], [*ARGS, '--port', '65536'],
                     [*ARGS, '--limit', PRIVATE], [*ARGS, '--snap', PRIVATE]):
            code, out, err, run = self.invoke(argv)
            self.assertEqual((code, out), (2, ''))
            self.assertTrue(err.endswith('CORE department hierarchy unavailable: invalid_arguments\n'))
            self.assertNotIn(PRIVATE, err)
            run.assert_not_called()

    def test_fixed_refusal_has_no_partial_counts_board_or_unknown_values(self):
        for data, code in ((b'{"blockers":["snapshot_not_admitted"]}', 'snapshot_not_admitted'),
                           (b'{"blockers":["department_inventory_limit"]}', 'department_inventory_limit'),
                           (b'{"edges":[]}', 'empty_department_inventory'),
                           (json.dumps({'edges': [['1', PRIVATE]]}).encode(), 'malformed_department_edge'),
                           (json.dumps({'blockers': [PRIVATE]}).encode(), 'unexpected_snapshot_response')):
            status, out, err, _ = self.invoke(ARGS, data)
            self.assertEqual((status, out, err), (1, '', f'CORE department hierarchy unavailable: {code}\n'))

    def test_driver_uses_only_fixed_sql_and_never_echoes_psql_failure(self):
        with patch.object(core.snapshot.shutil, 'which', return_value='/usr/bin/psql'), patch.dict(
            os.environ, {'PGHOSTADDR': 'external.invalid', 'PGOPTIONS': '-c suspicious=1', 'PGPASSWORD': PRIVATE}
        ), patch.object(core.snapshot.subprocess, 'run',
                        return_value=subprocess.CompletedProcess([], 3, b'incomplete', PRIVATE.encode())) as pg, \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(core.main(ARGS), 1)
        self.assertEqual((out.getvalue(), err.getvalue()), ('', 'CORE department hierarchy unavailable: snapshot_query_failed\n'))
        call = pg.call_args
        self.assertEqual(call.kwargs['env'], core.snapshot.ENV)
        self.assertEqual(call.kwargs['input'], core.SQL.read_bytes())
        self.assertEqual(call.kwargs['timeout'], 35)
        sql = call.kwargs['input'].decode()
        for clause in ('REPEATABLE READ READ ONLY', 'SET LOCAL search_path = pg_catalog',
                       'IS DISTINCT FROM \'autovacuum worker\'', 'FROM ONLY public.departments',
                       'LIMIT (:\'max_nodes\'::integer + 1)', 'NOT d.relrowsecurity', 'k.contype = \'p\''):
            self.assertIn(clause, sql)
        for forbidden in ('public.users', 'public."schoolOrganizations"', 'title', ' SELECT * ', 'UPDATE public'):
            self.assertNotIn(forbidden, sql)


if __name__ == '__main__':
    unittest.main()
