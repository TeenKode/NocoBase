"""Closed stock graph and evidence guards (no network, no database)."""
from copy import deepcopy
import json
import unittest

import edu_transfer_workflow_ci as ci
import edu_transfer_workflow_recipe as recipe


class RecipeGuards(unittest.TestCase):
    def test_exact_disabled_create_trigger_and_literal_id_types(self):
        plan = recipe.document()
        self.assertEqual(plan['platform'], '2.2.53')
        for trial in ('positive', 'late_rollback_test'):
            wf = plan[trial]['workflow']
            self.assertFalse(wf['enabled'])
            self.assertTrue(wf['sync'])
            self.assertEqual(wf['type'], 'collection')
            self.assertEqual(wf['config'], {'collection': 'main:' + recipe.REQUESTS, 'mode': 1,
                                           'rollbackOnFailure': True})
        intent = recipe.request('commit')['intent']
        for k, val in intent.items():
            if k.endswith('Id'):
                self.assertIs(type(val), str)
                self.assertGreater(int(val), 2**53)
        self.assertIs(type(recipe.request('typed')['intent']['personId']), int)

    def test_late_uses_exact_commit_nodes_then_native_end_failure(self):
        commit, late = recipe.graph('commit'), recipe.graph('late')
        self.assertEqual(commit[:-1], late[:-1])
        self.assertEqual((commit[-1]['config'], late[-1]['config']), ({'endStatus': 1}, {'endStatus': -1}))
        self.assertEqual([x['title'] for x in commit if x['type'] in ('update', 'create')],
                         ['close-form', 'close-enrollment', 'create-enrollment'])
        self.assertTrue(all(node['config']['collection'].startswith('main:') for node in commit
                            if node['type'] in ('query', 'update', 'create')))
        self.assertTrue(all(node['type'] in ('query', 'condition', 'end', 'create', 'update') for node in commit))

    def test_uses_actual_link_keys_and_only_changes_ends(self):
        nodes = {n['title']: n for n in recipe.graph('commit')}
        form, prior = nodes['close-form']['config']['params'], nodes['close-enrollment']['config']['params']
        self.assertEqual(form['filter'], recipe.PRIMARY.form_match())
        self.assertEqual(prior['filter'], recipe.PRIMARY.old_match())
        self.assertEqual(form['filter']['enrollmentId'], prior['filter']['id'])
        self.assertEqual(form['filter']['formKindId'], recipe.KIND)
        self.assertEqual(form['values'], {'endsBefore': recipe.CUT})
        self.assertEqual(prior['values'], {'endsBefore': recipe.CUT})
        self.assertEqual(nodes['create-enrollment']['config']['collection'], 'main:' + recipe.ENROLLMENTS)
        self.assertEqual(nodes['create-enrollment']['config']['params']['values'], recipe.PRIMARY.new_values())

    def test_future_overlap_is_not_reduced_to_target_class_or_cutoff_day(self):
        nodes = {n['title']: n for n in recipe.graph('overlap')}
        overlap = nodes['enrollment-overlap']['config']['params']['filter']['$and']
        self.assertIn({'personId': recipe.BLOCKED_PERSON}, overlap)
        self.assertIn({'id': {'$ne': recipe.BLOCKED_OLD}}, overlap)
        self.assertEqual(overlap[-1]['$or'], [
            {'classGroupId': recipe.BLOCKED_TARGET}, {'startsOn': None}, {'endsBefore': None},
            {'$and': [{'startsOn': {'$lt': recipe.YEAR_END}}, {'endsBefore': {'$gt': recipe.CUT}}]},
        ])
        strict = nodes['no-enrollment-overlap']['config']
        self.assertTrue(strict['rejectOnFalse'])
        self.assertEqual(strict['calculation']['operands'][0], [None])
        seeds = {vals['id']: vals for _, vals in recipe.seed_records()}
        conflict = seeds[recipe.FUTURE]
        self.assertNotEqual(conflict['classGroupId'], recipe.BLOCKED_TARGET)
        self.assertTrue(recipe.CUT < conflict['startsOn'] < recipe.YEAR_END)
        self.assertNotEqual(seeds[recipe.BLOCKED_FORM]['formKindId'], recipe.SCOPES['wrong-kind'].kind)
        self.assertEqual(float(recipe.KIND), float(recipe.SAME_TITLE_KIND))

    def test_zero_is_second_update_then_reject_on_exact_numeric_one(self):
        nodes = {n['title']: n for n in recipe.graph('zero')}
        self.assertEqual(nodes['close-form']['config']['params']['filter']['id'], recipe.OLD_FORM)
        self.assertEqual(nodes['close-enrollment']['config']['params']['filter']['id'], recipe.MISSING_UPDATE)
        for count, step in (('one-form', 'close-form'), ('one-enrollment', 'close-enrollment')):
            check = nodes[count]['config']
            self.assertTrue(check['rejectOnFalse'])
            self.assertEqual(check['calculation'], recipe.includes(1, '$jobsMapByNodeKey.' + nodes[step]['key']))
            self.assertIs(type(check['calculation']['operands'][0][0]), int)


class WitnessGuards(unittest.TestCase):
    def test_effective_main_acl_is_mandatory_even_if_legacy_is_clear(self):
        statement = ' '.join(ci.request_acl_statement().split())
        self.assertIn('REPEATABLE READ READ ONLY', statement)
        self.assertIn("""FROM ONLY public."dataSourcesRolesResources" """
                      """WHERE name='ciEduTransferRequests' AND "dataSourceKey"='main'""", statement)
        self.assertIn("""FROM ONLY public."rolesResources" WHERE name='ciEduTransferRequests'""", statement)

        def observed(**values):
            def read(sql):
                self.assertEqual(' '.join(sql.split()), statement)
                return json.dumps(values).encode('ascii')
            return read
        ci.require_request_acl(observed(db=ci.DB, effectiveMainClear=True, legacyClear=True))
        for invalid in (observed(db=ci.DB, legacyClear=True),
                        observed(db=ci.DB, effectiveMainClear=False, legacyClear=True),
                        observed(db=ci.DB, effectiveMainClear=1, legacyClear=True),
                        observed(db=ci.DB, effectiveMainClear=True, legacyClear=False),
                        observed(db='postgres', effectiveMainClear=True, legacyClear=True)):
            with self.assertRaisesRegex(ValueError, 'stock main-source mapping'):
                ci.require_request_acl(invalid)

    def test_preexisting_effective_grant_stops_even_collection_apply(self):
        def read(sql):
            if 'to_regclass' in sql:
                return json.dumps([ci.DB, True, True, True, True]).encode('ascii')
            self.assertIn('FROM ONLY public."dataSourcesRolesResources"', sql)
            return json.dumps({'db': ci.DB, 'legacyClear': True, 'effectiveMainClear': False}).encode('ascii')
        class NoApi:
            def request(self, *_args, **_opts):
                raise AssertionError('API must not run with an effective ACL override')
        with self.assertRaisesRegex(ValueError, 'stock main-source mapping'):
            ci.TestStand(NoApi(), read, 'synthetic').fixture()

    def test_effective_grant_added_after_setup_prevents_arming(self):
        def read(sql):
            self.assertIn('FROM ONLY public."dataSourcesRolesResources"', sql)
            return json.dumps({'db': ci.DB, 'legacyClear': True, 'effectiveMainClear': False}).encode('ascii')
        class Stand(ci.TestStand):
            def only_enabled(self, active=None):
                return None
            def check_graph(self, case, nodes, enabled):
                return None
            def call(self, *_args, **_opts):
                raise AssertionError('native enable must not run under an effective ACL override')
        stand = Stand(None, read, 'synthetic')
        stand.graph_ids['commit'] = recipe.synthetic_id(200)
        with self.assertRaisesRegex(ValueError, 'stock main-source mapping'):
            with stand.armed('commit', []):
                raise AssertionError('workflow became armed under an effective ACL override')

    def stock_trace(self, variant):
        steps = recipe.graph(variant)
        workflow, run_id = '9007199254768000', '9007199254768010'
        runs = {run_id: {'id': run_id, 'workflow': workflow, 'key': recipe.WORKFLOW_KEYS[variant],
                         'status': -1, 'context': {'data': recipe.request(variant)}}}
        nodes = [(step, str(9007199254768100 + i)) for i, step in enumerate(steps)]
        jobs, upstream = {}, None
        for i, (node, node_id) in enumerate(nodes):
            ident, title, node_type = str(9007199254768200 + i), node['title'], node['type']
            failed = title == recipe.LAST[variant]
            value = (not failed if node_type == 'condition' else
                     0 if node_type == 'update' and variant == 'zero' and title == 'close-enrollment' else
                     1 if node_type == 'update' else
                     recipe.PRIMARY.new_values() if node_type == 'create' else
                     {'id': ci.POSITIVE[title]} if title in ci.POSITIVE else None)
            jobs[ident] = {'id': ident, 'run': run_id, 'node': node_id, 'nodeKey': node['key'],
                           'upstream': upstream if node_type == 'end' or (node_type == 'condition' and not failed)
                           else None, 'status': -1 if failed else 1, 'result': value}
            upstream = ident
            if failed:
                break
        return workflow, nodes, (runs, jobs)

    def test_generic_422_or_job_status_is_not_a_rollback_trace(self):
        workflow, nodes, observed = self.stock_trace('late')
        ci.check_execution(({}, {}), observed, 'late', workflow, nodes)
        expected = 'WORKFLOW_ROLLBACK_ON_FAILURE'
        ci.error({'errors': [{'message': 'Refused', 'code': expected}]}, expected)
        for denied in ({'errors': [{'message': 'generic error'}]}, {'errors': []},
                       {'errors': [{'message': 'generic error', 'code': expected}], 'data': None}):
            with self.assertRaises(ValueError):
                ci.error(denied, expected)
        for false_count in (True, '1', 0, [1]):
            altered = deepcopy(observed)
            match = next(row for row in altered[1].values() if row['result'] == 1 and type(row['result']) is int)
            match['result'] = false_count
            with self.assertRaises(ValueError):
                ci.check_execution(({}, {}), altered, 'late', workflow, nodes)
        altered = deepcopy(observed)
        create = next(key for key,row in altered[1].items() if isinstance(row['result'], dict)
                      and row['result'].get('id') == recipe.NEW)
        del altered[1][create]
        with self.assertRaises(ValueError):
            ci.check_execution(({}, {}), altered, 'late', workflow, nodes)

    def test_observed_zero_cannot_be_relabelled_as_other_failure(self):
        workflow, nodes, observed = self.stock_trace('zero')
        ci.check_execution(({}, {}), observed, 'zero', workflow, nodes)
        faulty = deepcopy(observed)
        job = next(row for row in faulty[1].values() if row['result'] is False)
        job['status'] = -2
        with self.assertRaises(ValueError):
            ci.check_execution(({}, {}), faulty, 'zero', workflow, nodes)

    def test_no_form_copy_or_unrelated_id_damage(self):
        start = {name: {} for name in (*ci.RESOURCES, recipe.REQUESTS)}
        for table, item in recipe.seed_records():
            start[table][item['id']] = item
        current = deepcopy(start)
        current[recipe.REQUESTS][recipe.REQUEST_IDS['commit']] = recipe.request('commit')
        current[recipe.ENROLLMENTS][recipe.OLD]['endsBefore'] = recipe.CUT
        current[recipe.FORMS][recipe.OLD_FORM]['endsBefore'] = recipe.CUT
        current[recipe.ENROLLMENTS][recipe.NEW] = recipe.PRIMARY.new_values()
        ci.assert_cutover(start, current)
        for table, key, field, wrong in ((recipe.FORMS, recipe.OTHER_FORM, 'title', 'wrong'),
                                         (recipe.ENROLLMENTS, recipe.OLD, 'personId', recipe.NAMESAKE),
                                         (recipe.FORMS, recipe.OLD_FORM, 'enrollmentId', recipe.NEW)):
            changed = deepcopy(current)
            changed[table][key][field] = wrong
            with self.assertRaises(ValueError):
                ci.assert_cutover(start, changed)


if __name__ == '__main__':
    unittest.main()
