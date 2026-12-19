"""Read-only guard tests; native API and PG state evidence come from smoke-ci.sh."""
from email.message import Message
import json
import sys
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
import pre_review_ci as review
import pre_workbook_ci as workbook


VALUES = {'observedOn': workbook.DAY, **dict(zip((name for name, _ in workbook.METRICS),
                                                  workbook.GOLDEN[0], strict=True)),
          'reviewCode': review.CASES[0][0], 'basis': review.BASIS}
STAGE, WORKFLOW, NODE, USER = '9007199254740993', '9007199254740997', '9007199254741001', '5'
IDS = ('9007199254741003', '9007199254741004', '9007199254741005')


def empty():
    return {name: [] for name in review.TABLES}


def wire(state):
    return json.dumps(state).encode('utf-8')


def graph(status=0, action=None):
    task, job, execution = IDS
    result = review.decision(action)['result'] if action else None
    saved = empty()
    saved[review.TASKS].append({'id': task, 'jobId': job, 'userId': USER, 'workflowId': WORKFLOW,
                                'nodeId': NODE, 'executionId': execution, 'status': status, 'result': result})
    saved['jobs'].append({'id': job, 'nodeId': NODE, 'executionId': execution, 'status': status, 'result': result})
    saved['executions'].append({'id': execution, 'workflowId': WORKFLOW, 'status': status,
                                'context': {'data': {'id': int(STAGE), **VALUES}}})
    return saved


class ReviewGuards(unittest.TestCase):
    def test_invalid_projection_is_refused_before_login_or_any_request(self):
        rows = [{**VALUES, 'scopeId': STAGE}, {**VALUES, 'distinctEnrolledPeople': False}]
        client, query = Mock(), Mock()
        with self.assertRaises(ValueError):
            review.exercise(client, ('test-only', 'not-used'), rows, query)
        self.assertEqual(client.mock_calls, [])
        query.assert_not_called()

    def test_exact_native_id_accepts_bigint_without_number_conversion(self):
        self.assertEqual(review.native_id(STAGE), STAGE)
        self.assertEqual(review.native_id(int(STAGE)), STAGE)
        for invalid in (None, False, 0, 1.0, -2, '01', '+2', '2\n', '２', 2**63):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                review.native_id(invalid)

    def test_execution_direct_projection_rejects_ids_fields_bool_and_missing_counts(self):
        record = {'id': STAGE, 'createdById': 1, **VALUES}
        self.assertEqual(review.source_record(record, STAGE, VALUES), record)
        for invalid in (
            {**record, 'personId': 7}, {**record, 'academicYearId': 9}, {**record, 'rawReceipt': {}},
            {**record, 'publicQuerySha256': '0' * 64}, {**record, 'activeDepartments': True},
            {**record, 'id': '9007199254740992'}, {k: v for k, v in record.items() if k != 'scopedGroups'},
        ):
            with self.subTest(keys=tuple(invalid.keys())), self.assertRaises(ValueError):
                review.source_record(invalid, STAGE, VALUES)

    def test_read_explicitly_selects_execution_identity_and_context(self):
        for params in (('pageSize', 8), ('filterByTk', IDS[0])):
            with self.subTest(parameter=params[0]):
                query = review.task_read_query(params, filters={'userId': USER})
                self.assertEqual(query[0], params)
                self.assertEqual([value for key, value in query if key == 'appends[]'],
                                 ['execution.id', 'execution.context'])
                self.assertEqual(json.loads(query[-1][1]), {'userId': USER})

    def test_stock_denial_shapes_are_closed_and_attachment_free(self):
        inbox = {'data': [], 'meta': {'page': 1, 'pageSize': 8, 'hasNext': False}}
        missing = {'data': None}
        denied = {'errors': [{'message': 'No permissions', 'code': 'FORBIDDEN'}]}
        headers = Message()
        headers['Content-Type'] = 'application/json; charset=utf-8'
        markers = (review.BASIS, workbook.DAY, STAGE)
        for shape, valid in (('list', inbox), ('get', missing), ('error', denied)):
            review.empty_reply(headers, wire(valid), shape, markers)
        for shape, invalid in (
            ('list', {**inbox, 'other': {'context': VALUES}}),
            ('list', {**inbox, 'meta': {**inbox['meta'], 'count': 1}}),
            ('list', {**inbox, 'meta': {**inbox['meta'], 'hasNext': 0}}),
            ('list', {**inbox, 'meta': {**inbox['meta'], 'hasNext': True}}),
            ('get', {**missing, 'errors': [{'message': review.BASIS}]}),
            ('error', {**denied, 'meta': {'context': VALUES}}),
            ('error', {'errors': [{'message': 'Denied', 'context': VALUES}]}),
            ('error', {'errors': [{'message': f'Denied: {review.BASIS}'}]}),
            ('error', {'errors': [{'message': f'Denied: {STAGE}'}]}),
            ('error', {'errors': [{'message': f'Denied: {workbook.DAY}'}]}),
        ):
            with self.subTest(shape=shape, keys=tuple(invalid)), self.assertRaises(ValueError):
                review.empty_reply(headers, wire(invalid), shape, markers)
        for body in (b'', b'PK\x03\x04', b'{"data":null,"data":null}', b'{"errors":' + b' ' * 4096):
            with self.assertRaises(ValueError):
                review.empty_reply(headers, body, 'get', markers)
        for field, value in (('Content-Disposition', ''), ('Location', '/private'), ('Content-Location', '/private'),
                             ('Content-Type', 'application/octet-stream'), ('X-Unexpected', STAGE)):
            h = Message()
            h['Content-Type'] = 'application/json'
            h[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                review.empty_reply(h, wire(missing), 'get', markers)

    def test_fixed_snapshot_is_read_only_bounded_and_no_unexpected_tasks(self):
        query = Mock(return_value=wire(empty()))
        self.assertEqual(review.snapshot(query), empty())
        sql, = query.call_args.args
        self.assertTrue(sql.startswith('BEGIN READ ONLY; SELECT '))
        self.assertTrue(sql.endswith('; COMMIT;'))
        self.assertEqual(sql.count('FROM ONLY public.'), len(review.TABLES))
        self.assertEqual(sql.count('LIMIT 5'), len(review.TABLES))
        for value in (wire(None), b'\xff', b' ' * (48*1024), wire({}),
                      wire({**empty(), 'jobs': [None]}), wire({**empty(), 'jobs': [{}] * 5}),
                      wire({**empty(), 'asyncTasks': [{'id': 1}]})):
            with self.subTest(size=len(value)), self.assertRaisesRegex(ValueError, '^PRE review: '):
                review.snapshot(Mock(return_value=value))

    def wait(self, saved, status=0, action=None, prior=None):
        return review.wait_for(Mock(return_value=wire(saved)), prior or empty(), WORKFLOW, NODE, USER,
                               STAGE, VALUES, status, action)

    def test_independently_requires_all_persisted_native_states_and_empty_form(self):
        for _, action, status in review.CASES:
            self.assertEqual(self.wait(graph(status, action), status, action)[1], IDS)
        self.assertEqual(self.wait(graph())[1], IDS)
        for table, changes in (
            (review.TASKS, {'userId': '6'}), (review.TASKS, {'jobId': '9'}),
            ('jobs', {'nodeId': '7'}), ('jobs', {'status': False}), ('executions', {'workflowId': '8'}),
            ('executions', {'context': {'data': {'id': STAGE, **VALUES}, 'extra': {}}}),
            ('executions', {'context': {'data': {'id': STAGE, **VALUES, 'scopeId': '8'}}}),
        ):
            saved = graph()
            saved[table][0].update(changes)
            with self.subTest(table=table, keys=tuple(changes)), self.assertRaises(ValueError):
                self.wait(saved)
        saved = graph(1, 'checked')
        saved['jobs'][0]['result']['review']['other'] = 'disallowed'
        with self.assertRaisesRegex(ValueError, 'result differs'):
            self.wait(saved, 1, 'checked')

    def test_missing_terminal_times_out_without_resubmission(self):
        with patch.object(review.time, 'monotonic', side_effect=[0, 21]), patch.object(review.time, 'sleep') as sleep:
            with self.assertRaisesRegex(ValueError, 'did not reach'):
                self.wait(graph(), 1, 'checked')
        sleep.assert_not_called()

    def test_changed_previous_or_duplicate_is_refused_immediately(self):
        saved = graph()
        saved['jobs'].append({**saved['jobs'][0], 'id': '13'})
        with self.assertRaisesRegex(ValueError, 'duplicated'):
            self.wait(saved)
        for changed in (-5, False):
            saved = graph()
            saved['executions'][0]['status'] = changed
            with self.assertRaisesRegex(ValueError, 'changed or duplicated'):
                self.wait(saved, prior=graph())

    def test_provision_reads_disabled_exact_mode_and_literal_assignee_before_enable(self):
        trigger = {'collection': 'main:' + review.COLLECTION, 'mode': 1}
        flow = {'id': WORKFLOW, 'title': review.WORKFLOW, 'enabled': False, 'sync': False,
                'type': 'collection', 'config': trigger}
        node = {'id': NODE, 'workflowId': WORKFLOW, 'title': review.NODE, 'type': 'manual',
                'config': {'assignees': [int(USER)], 'mode': 0, 'forms': {'review': {'type': 'custom', 'actions': [
                    {'key': 'checked', 'status': 1}, {'key': 'return', 'status': -5}
                ]}}}}
        def fixture(flow_readback, node_readback, good=True):
            client = Mock()
            client.api.side_effect = [flow, node, flow_readback, [node_readback]]
            if good:
                client.api.side_effect = [flow, node, flow_readback, [node_readback], {}, {**flow, 'enabled': True}, [node]]
            return client

        client = fixture(flow, node)
        self.assertEqual(review.provision(client, {}, int(USER)), (WORKFLOW, NODE))
        calls = client.api.call_args_list
        self.assertEqual([call.args[0].rsplit(':', 1)[1] for call in calls],
                         ['create', 'create', 'get', 'list', 'update', 'get', 'list'])
        self.assertEqual(calls[0].kwargs['values']['enabled'], False)
        self.assertEqual(calls[4].kwargs['values'], {'enabled': True})
        invalid_case = [
            ({**flow, 'enabled': True}, node),
            ({**flow, 'config': {**trigger, 'mode': True}}, node),
            (flow, {**node, 'config': {**node['config'], 'assignees': [USER]}}),
            (flow, {**node, 'config': {**node['config'], 'forms': {'review': {'type': 'create'}}}}),
            (flow, {**node, 'downstreamId': NODE}),
        ]
        for saved_flow, saved_node in invalid_case:
            client = fixture(saved_flow, saved_node, good=False)
            with self.assertRaises(ValueError):
                review.provision(client, {}, int(USER))
            self.assertNotIn('workflows:update', [call.args[0] for call in client.api.call_args_list])

    def test_disarm_preserves_prior_review_evidence_and_closed_acl(self):
        from copy import deepcopy
        prior = graph(1, 'checked')
        prior['workflowStats'] = [{'key': 'fixed-stat', 'executed': 2}]
        prior[review.COLLECTION] = [{'id': STAGE, **VALUES}]
        prior['acl'] = {table: [2, 'a' * 64] for table in review.DISARM_ACL}
        trigger = {'collection': 'main:' + review.COLLECTION, 'mode': 1}
        flow = {'id': WORKFLOW, 'type': 'collection', 'title': review.WORKFLOW, 'sync': False,
                'current': True, 'enabled': True, 'config': trigger, 'updatedAt': 'before'}
        owned_node = {'id': NODE, 'workflowId': WORKFLOW, 'upstreamId': None, 'downstreamId': None,
                      'title': review.NODE, 'type': 'manual', 'config': review.manual_config(USER)}

        def fixture(given, given_node=owned_node):
            api = Mock(side_effect=[flow, [owned_node], [], given, [given_node]])
            client = Mock()
            client.api = api
            return client

        after = flow | {'enabled': False, 'updatedAt': 'after'}
        client = fixture(after)
        query = Mock(side_effect=[wire(prior), wire(prior)])
        review.disarm_owned(client, query, {}, WORKFLOW, NODE, USER)
        self.assertEqual(query.call_count, 2)
        sql = query.call_args.args[0]
        self.assertIn('REPEATABLE READ READ ONLY', sql)
        self.assertIn('dataSourcesRolesResources', sql)
        self.assertIn('rolesResources', sql)
        self.assertNotIn('password', sql.lower())
        self.assertEqual([call.args[0] for call in client.api.call_args_list].count('workflows:update'), 1)
        for table in (review.TASKS, 'jobs', 'executions', 'workflowStats', review.COLLECTION, 'acl'):
            changed = deepcopy(prior)
            if table == 'acl':
                changed[table]['rolesUsers'][1] = 'b' * 64
            else:
                changed[table].clear()
            client = fixture(after)
            with self.subTest(table=table), self.assertRaisesRegex(ValueError, 'changed prior review history or ACL'):
                review.disarm_owned(client, Mock(side_effect=[wire(prior), wire(changed)]),
                                    {}, WORKFLOW, NODE, USER)
            self.assertEqual([call.args[0] for call in client.api.call_args_list].count('workflows:update'), 1)

        changed_node = owned_node | {'updatedAt': 'another edit'}
        with self.assertRaisesRegex(ValueError, 'changed more than enabled'):
            review.disarm_owned(fixture(after, changed_node), Mock(return_value=wire(prior)),
                                {}, WORKFLOW, NODE, USER)


    def test_disarm_fails_closed_before_update_if_acl_snapshot_is_incomplete(self):
        client = Mock()
        client.api.side_effect = [
            {'id': WORKFLOW, 'type': 'collection', 'title': review.WORKFLOW, 'sync': False, 'current': True,
             'enabled': True, 'config': {'collection': 'main:' + review.COLLECTION, 'mode': 1}},
            [{'id': NODE, 'workflowId': WORKFLOW, 'upstreamId': None, 'downstreamId': None,
              'title': review.NODE, 'type': 'manual', 'config': review.manual_config(USER)}],
        ]
        malformed = graph(1, 'checked')
        malformed['acl'] = {'rolesResources': [2, 'a' * 64]}
        with self.assertRaisesRegex(ValueError, 'bounded ACL'):
            review.disarm_owned(client, Mock(return_value=wire(malformed)), {}, WORKFLOW, NODE, USER)
        self.assertNotIn('workflows:update', [call.args[0] for call in client.api.call_args_list])


if __name__ == '__main__':
    unittest.main()
