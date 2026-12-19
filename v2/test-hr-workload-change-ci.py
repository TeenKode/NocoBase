"""Offline false-pass controls; real Workflow/SQL evidence is tested separately."""
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.dont_write_bytecode = True
import hr_workload_change_ci as ci
import hr_workload_change_recipe as recipe
import hr_workload_ci as original


BOUNDARY = {'db': ci.DB, 'pg17': True, 'utf8': True, 'effectiveClear': True,
            'legacyClear': True, 'noSideWorkflow': True}
COLLISION = {'unique': True, 'parent23505': True, 'exactParentPK': True, 'exactField': True}


def exact_graph(case):
    return [(spec, str(i + 70)) for i, spec in enumerate(recipe.graph(case))]


def by_title(case):
    return {node['title']: node for node in recipe.graph(case)}


def fake_late():
    nodes = exact_graph('late')
    run = {'id': '101', 'workflow': '21', 'key': recipe.WORKFLOW_KEYS['late'], 'status': -2,
           'context': {'data': recipe.request('late')}}
    runs, jobs, preceding = {'101': run}, {}, None
    for i, (node, ident) in enumerate(nodes):
        key, label, kind = str(i + 150), node['title'], node['type']
        status = -2 if kind == 'create' else 1
        job = {'id': key, 'run': run['id'], 'node': ident, 'nodeKey': node['key'],
               'upstream': preceding if kind == 'condition' else None, 'status': status}
        preceding = key
        if kind == 'condition':
            job['result'] = True
        elif kind == 'update':
            job['result'] = 1
        elif kind == 'create':
            job['result'] = dict(COLLISION)
        else:
            job['result'] = deepcopy(node['config']['params']['filter']) if node['config']['failOnEmpty'] else None
        jobs[key] = job
        if label == 'append-workload':
            break
    return nodes, (runs, jobs)


def state():
    result = {name: {} for name in (*recipe.RESOURCES, recipe.REQUESTS)}
    for table, values in recipe.seed_records():
        result[table][values['id']] = ci.stored(values)
    return result


class Guards(unittest.TestCase):
    def test_config_is_explicit_single_source_create_only_disabled_at_rest(self):
        doc = recipe.document()
        self.assertEqual(doc['platform'], '2.2.53')
        self.assertIs(doc['synthetic_only'], True)
        self.assertEqual(doc['request_collection'], recipe.request_collection())
        self.assertEqual(doc['request_collection']['fields'], [{'name': 'intent', 'type': 'json', 'interface': 'json'}])
        self.assertEqual(doc['positive']['request'], recipe.request('commit'))
        self.assertEqual(doc['late_create_collision_test']['linear_nodes'], recipe.graph('late'))
        for case in recipe.SCOPES:
            trigger = recipe.trigger(case)
            self.assertIs(trigger['enabled'], False)
            self.assertIs(trigger['sync'], True)
            self.assertEqual(trigger['type'], 'collection')
            self.assertEqual(trigger['config'],
                             {'collection': 'main:' + recipe.REQUESTS, 'mode': 1, 'rollbackOnFailure': True})
            self.assertNotIn('condition', trigger['config'])
            self.assertTrue(all(x['type'] in ('query', 'condition', 'create', 'update', 'end') and
                                x['config'].get('collection', 'main:').startswith('main:')
                                for x in recipe.graph(case)))

    def test_full_finite_dates_and_intent_identity_are_not_generic(self):
        for override in ({'end': recipe.T}, {'end': 'infinity'}, {'end': '2030-07-02'},
                         {'department': str(2**63)}, {'person': int(recipe.PERSON)},
                         {'old': recipe.NEW}, {'old_rate': '0.5'}, {'old_rate': 0.5000},
                         {'old_minutes': True}, {'old_minutes': '1080'}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                recipe.verify_reviewed_scope(replace(recipe.PRIMARY, **override))
        for alias in ('preview', 'any-caller', ''):
            with self.assertRaises(ValueError):
                recipe.graph(alias)
            with self.assertRaises(ValueError):
                recipe.request(alias)
        self.assertLess(recipe.EMP_START, recipe.S)
        self.assertLess(recipe.S, recipe.T)
        self.assertLess(recipe.T, recipe.E)
        self.assertLess(recipe.E, recipe.EMP_END)

    def test_rate_and_minutes_stay_separate_exact_literals(self):
        graph = by_title('commit')
        calc = graph['typed-intent']['config']['calculation']['group']['calculations']
        wanted = {tuple(x['operands'][1:]): x['operands'][0] for x in calc}
        self.assertEqual(wanted[('{{$context.data.intent.newRate}}',)], ['0.3333'])
        self.assertEqual(wanted[('{{$context.data.intent.newMinutesPerWeek}}',)], [900])
        self.assertEqual(wanted[('{{$context.data.intent.oldRate}}',)], ['0.5000'])
        self.assertEqual(wanted[('{{$context.data.intent.oldMinutesPerWeek}}',)], [1080])
        self.assertTrue(all(item['calculator'] == 'includes' for item in calc))
        self.assertIs(type(recipe.request('numeric-id')['intent']['oldWorkloadId']), int)
        self.assertIs(type(recipe.request('numeric-rate')['intent']['newRate']), float)
        self.assertIs(type(recipe.request('string-minutes')['intent']['newMinutesPerWeek']), str)
        self.assertEqual(graph['append-workload']['config']['params']['values'], recipe.PRIMARY.new_values())
        self.assertEqual(graph['read-successor']['config']['params']['filter'], recipe.PRIMARY.new_values())

    def test_update_exact_scope_and_same_transaction_readback(self):
        sequence = [node['title'] for node in recipe.graph('commit')]
        after = sequence[sequence.index('close-old'):]
        self.assertEqual(after, ['close-old', 'one-old', 'read-closed-old', 'append-workload', 'read-successor', 'finish'])
        graph = by_title('commit')
        params = graph['close-old']['config']['params']
        self.assertEqual(params, {'filter': recipe.PRIMARY.old_match(), 'values': {'endsBefore': recipe.T}})
        one = graph['one-old']['config']
        self.assertIs(one['rejectOnFalse'], True)
        self.assertEqual(one['calculation'],
                         recipe.includes(1, '$jobsMapByNodeKey.' + graph['close-old']['key']))
        self.assertIs(type(one['calculation']['operands'][0][0]), int)
        self.assertEqual(graph['read-closed-old']['config']['params']['filter'],
                         recipe.PRIMARY.old_match() | {'endsBefore': recipe.T})
        self.assertTrue(graph['read-closed-old']['config']['failOnEmpty'])

    def test_competing_even_future_or_undated_are_not_truncated(self):
        graph = by_title('commit')
        self.assertEqual(graph['competing-workload']['config'],
                         {'collection': 'main:' + recipe.FACTS, 'multiple': False, 'failOnEmpty': False,
                          'params': {'filter': {'assignmentId': recipe.ASSIGNMENT, 'id': {'$ne': recipe.OLD}}}})
        self.assertEqual(graph['no-competing-workload']['config']['calculation'],
                         recipe.includes(None, '$jobsMapByNodeKey.' + graph['competing-workload']['key']))
        found = state()
        future, unknown = found[recipe.FACTS][recipe.COMPETITOR], found[recipe.FACTS][recipe.UNDATED_COMPETITOR]
        self.assertEqual(future['assignmentId'], recipe.OVERLAP_ASSIGNMENT)
        self.assertLess(recipe.T, future['startsOn'])
        self.assertLess(future['startsOn'], recipe.E)
        self.assertEqual(unknown['assignmentId'], recipe.UNKNOWN_ASSIGNMENT)
        self.assertIsNone(unknown['startsOn'])

    def test_wrong_link_is_real_and_truncated_employment_is_active_at_cut(self):
        seeds = state()
        wrong, short = recipe.SCOPES['wrong-person'], recipe.SCOPES['short-employment']
        self.assertEqual(seeds[recipe.ASSIGNMENTS][wrong.assignment]['employmentPeriodId'], wrong.employment)
        self.assertEqual(seeds[recipe.EMPLOYMENTS][wrong.employment]['personId'], recipe.NAMESAKE)
        self.assertEqual(wrong.employment_match()['personId'], recipe.PERSON)
        cutoff = seeds[recipe.EMPLOYMENTS][short.employment]['endsBefore']
        self.assertLess(recipe.T, cutoff)
        self.assertLess(cutoff, recipe.E)
        self.assertEqual(short.employment_match()['endsBefore'], recipe.EMP_END)
        for label, key in (('stale-date', 'endsBefore'), ('stale-rate', 'rate'), ('stale-minutes', 'minutesPerWeek')):
            good, stale = recipe.PRIMARY.old_match(), recipe.SCOPES[label].old_match()
            self.assertEqual([name for name in good if stale[name] != good[name]], [key])
            self.assertEqual(recipe.LAST[label], 'old-workload')

    def test_only_test_create_id_differs_and_positive_absence_guard_remains(self):
        good, late = recipe.graph('commit'), recipe.graph('late')
        append, = (node for node in good if node['type'] == 'create')
        self.assertEqual(append['config']['params']['values']['id'], recipe.NEW)
        append['config']['params']['values']['id'] = recipe.COLLISION
        self.assertEqual(good, late)
        self.assertNotEqual(recipe.NEW, recipe.COLLISION)
        self.assertEqual(float(recipe.NEW), float(recipe.COLLISION))
        self.assertEqual(by_title('late')['occupied-successor']['config']['params']['filter'], {'id': recipe.NEW})
        self.assertEqual(by_title('late')['finish']['config']['endStatus'], 1)

    def test_boundary_requires_both_acl_stores_and_no_enabled_workload_trigger(self):
        calls = []
        def read(value):
            def take(sql):
                calls.append(sql)
                return json.dumps(value).encode('ascii')
            return take
        ci.require_boundary(read(BOUNDARY))
        self.assertEqual(len(calls), 1)
        self.assertIn('ISOLATION LEVEL REPEATABLE READ READ ONLY', calls[0])
        self.assertIn('ONLY public."dataSourcesRolesResources"', calls[0])
        self.assertIn('ONLY public."rolesResources"', calls[0])
        self.assertIn('\"dataSourceKey\"=\'main\'', calls[0])
        self.assertIn("WHERE enabled AND type='collection'", calls[0])
        self.assertIn("'main:schoolWorkloadFacts','schoolWorkloadFacts'", calls[0])
        for key in ('legacyClear', 'effectiveClear', 'noSideWorkflow'):
            with self.assertRaisesRegex(ValueError, 'outside the owned boundary'):
                ci.require_boundary(read(BOUNDARY | {key: False}))
            with self.assertRaisesRegex(ValueError, 'outside the owned boundary'):
                ci.require_boundary(read({k: v for k, v in BOUNDARY.items() if k != key}))

    def test_late_native_evidence_refuses_wrong_status_partial_trace_or_count_types(self):
        nodes, seen = fake_late()
        self.assertEqual(ci.check_execution(({}, {}), seen, 'late', '21', nodes), seen)
        close_index = next(i for i, (node, _) in enumerate(nodes) if node['title'] == 'close-old')
        read_index = next(i for i, (node, _) in enumerate(nodes) if node['title'] == 'read-closed-old')
        for number in (0, True, '1', 1.0):
            wrong = deepcopy(seen)
            wrong[1][str(150 + close_index)]['result'] = number
            with self.assertRaisesRegex(ValueError, 'exactly one'):
                ci.check_execution(({}, {}), wrong, 'late', '21', nodes)
        wrong = deepcopy(seen)
        del wrong[1][str(150 + read_index)]
        with self.assertRaisesRegex(ValueError, 'missing, later'):
            ci.check_execution(({}, {}), wrong, 'late', '21', nodes)
        wrong = deepcopy(seen)
        wrong[0]['101']['status'] = -1
        with self.assertRaisesRegex(ValueError, 'terminal status'):
            ci.check_execution(({}, {}), wrong, 'late', '21', nodes)

    def test_late_native_evidence_is_exact_pk_and_no_later_job(self):
        nodes, seen = fake_late()
        last = next(reversed(seen[1]))
        for key in COLLISION:
            wrong = deepcopy(seen)
            wrong[1][last]['result'][key] = False
            with self.assertRaisesRegex(ValueError, 'native collision'):
                ci.check_execution(({}, {}), wrong, 'late', '21', nodes)
        wrong = deepcopy(seen)
        wrong[1]['999'] = dict(wrong[1][last], id='999', status=1)
        with self.assertRaisesRegex(ValueError, 'missing, later'):
            ci.check_execution(({}, {}), wrong, 'late', '21', nodes)
        sql = ci.trace_statement('schoolWorkloadFacts_pkey')
        for fragment in ('parent,code', '23505', 'parent,constraint', 'fields,id', recipe.COLLISION):
            self.assertIn(fragment, sql)
        self.assertNotIn('parent,detail', sql)
        self.assertNotIn('parent,sql', sql)

    def test_cutover_rejects_dropped_minutes_overwritten_history_and_unrelated_changes(self):
        baseline = state()
        good = deepcopy(baseline)
        good[recipe.FACTS][recipe.OLD]['endsBefore'] = recipe.T
        good[recipe.FACTS][recipe.NEW] = ci.stored(recipe.PRIMARY.new_values())
        request = recipe.request('commit')
        good[recipe.REQUESTS][request['id']] = request
        ci.assert_cutover(baseline, good)
        for target, field, substitute in ((recipe.OLD, 'minutesPerWeek', '900'), (recipe.OLD, 'rate', '0.5'),
                                          (recipe.NEW, 'minutesPerWeek', 900), (recipe.NEW, 'rate', '0.33330'),
                                          (recipe.CONTROL, 'minutesPerWeek', '900'),
                                          (recipe.COLLISION, 'rate', '0.3333')):
            broken = deepcopy(good)
            broken[recipe.FACTS][target][field] = substitute
            with self.assertRaisesRegex(ValueError, 'physical synthetic|exact committed|unrelated'):
                ci.assert_cutover(baseline, broken)

    def test_unchanged_archive_cli_uses_controlled_exact_arguments_and_results(self):
        seen = []
        database = 'otkrytie_rehearsal_aaaaaaaaaaaaaaaa'
        def runner(cmd, **_):
            self.assertEqual(cmd[:6], ['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B'])
            self.assertEqual(Path(cmd[6]).name, original.SCRIPTS[0])
            department, day, want = ci.ARCHIVE_CHECKS[len(seen)]
            self.assertEqual(cmd[7:], original.args_for(database, department, day))
            seen.append(department)
            returncode, stdout, stderr = original.expected(want)
            return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)
        with redirect_stdout(io.StringIO()):
            ci.readers(database, runner=runner)
        self.assertEqual(len(seen), 5)

    def test_native_glue_before_retirement_and_dedicated_restore_hook(self):
        root = Path(__file__).resolve().parent
        native = (root / 'test-school-acl.py').read_text()
        armed = 'hr_workload_change_ci.exercise(native, root, reader, public)'
        later = 'catalog_role_retirement_ci.exercise(native, root, user, password, reader, public, private,'
        self.assertEqual(native.count(armed), 1)
        self.assertLess(native.index(armed), native.index(later))
        restored = (root / 'rehearse-backup-ci.py').read_text()
        self.assertEqual(restored.count('hr_workload_change_ci.verify_restored(pg, source, target)'), 1)


if __name__ == '__main__':
    unittest.main()
