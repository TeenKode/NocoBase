"""Directed fail-closed guards; the stock HTTPS/PG witness runs separately."""
from copy import deepcopy
from email.message import Message
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import pre_workbook_runtime_ci as host
import review_block_alert_ci as p
import review_block_alert_runtime_ci as runtime

USER, PEER = 43, 44
WORK, NODE, REQUEST, RUN, JOB = '70', '71', '72', '73', '74'
MESSAGE = '00000000-0000-4000-8000-000000000081'
LOG = '00000000-0000-4000-8000-000000000082'
DATABASE = 'otkrytie_ci_xlsx_1234567812345678'
UNIT = 'otkrytie-pre-xlsx-ci-1234567812345678-server.service'
ROOT = {'role': 'root', 'token': 'unissued-fixture-test-token'}


def message(uid=MESSAGE, user=USER, status='unread', control=False):
    return dict(id=uid, userId=user, channelName=p.CHANNEL, status=status, receiveTimestamp='1',
                title=p.CONTROL_TITLE if control else p.TITLE, content=p.CONTROL_BODY if control else p.CONTENT,
                options={}, createdAt='2030-01-01T00:00:00Z', updatedAt='2030-01-01T00:00:00Z')


def synthetic():
    old = {key: [] for key in p.KEYS}
    request = {'id': REQUEST, 'state': p.BLOCKED}
    old[p.REQUESTS] = [request]
    old[p.CHANNELS] = [p.channel()]
    old['prior'] = {'test-scope': [1, 'ab' * 32]}
    old[p.INBOX] = [message(uid, who, control=True) for uid, who in zip(p.CONTROL_IDS, (USER, PEER), strict=True)]
    newer = deepcopy(old)
    newer['executions'].append({'id': RUN, 'workflowId': WORK, 'key': p.TRIGGER, 'status': 1, 'context': {'data': request}})
    newer['jobs'].append({'id': JOB, 'nodeId': NODE, 'nodeKey': p.NODE, 'executionId': RUN, 'upstreamId': None, 'status': 1,
                          'result': {'status': 'success', 'triggerFrom': 'workflow', 'channelName': p.CHANNEL, 'queued': False}})
    newer[p.SEND_LOGS].append({'id': LOG, 'channelName': p.CHANNEL, 'channelTitle': p.CHANNEL_TITLE,
                               'triggerFrom': 'workflow', 'notificationType': p.CHANNEL_TYPE, 'status': 'success',
                               'reason': None, 'message': {k: v for k, v in p.node(USER)['config'].items() if k != 'ignoreFail'}})
    newer[p.INBOX].append(message())
    return old, newer, request


class Guards(unittest.TestCase):
    def test_exact_single_positive_safe_id_and_closed_literal_recipe(self):
        self.assertEqual(p.safe_account('9007199254740991'), 9007199254740991)
        for value in (True, False, None, -1, 1.0, '01', '１', '1\n', 2**53, str(2**53)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                p.safe_account(value)
        for value in ('44', [USER], True):
            with self.assertRaises(ValueError):
                p.node(value)
        self.assertEqual(p.node(USER)['config']['receivers'], [USER])
        self.assertIs(p.node(USER)['config']['ignoreFail'], False)
        self.assertEqual(p.channel()['notificationType'], 'in-app-message')
        self.assertIs(p.trigger()['sync'], False)
        self.assertIs(p.trigger()['enabled'], False)
        self.assertEqual(p.trigger()['config'],
                         {'collection': 'main:' + p.REQUESTS, 'mode': 1, 'condition': {'state': {'$eq': p.BLOCKED}}})

    def test_closed_tls_allowlist_excludes_direct_send_test_delivery_or_ws(self):
        text = runtime.gateway_config(Path('/opt/private-ci'))
        for forbidden in ('notification:send', 'notificationMessages:send', 'workflows:execute',
                          'notificationNodes:test', 'notificationInAppMessages:create', '/ws', 'auth:signIn'):
            self.assertNotIn(forbidden, text)
        for action in p.GET | p.POST:
            self.assertIn('location = /api/' + action, text)
        self.assertIn('proxy_next_upstream off;', text)
        self.assertIn('location / { return 404; }', text)
        self.assertIn('listen 127.0.0.1:18443 ssl;', text)

    def test_one_shot_consumed_even_when_transport_is_unknown(self):
        opener = Mock()
        opener.open.side_effect = OSError('opaque error from transport')
        wire = p.Wire(opener)
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, 'do not replay'):
                wire.request(p.REQUESTS + ':create', ROOT, values={'state': p.BLOCKED})
        self.assertEqual(wire.positive_attempts, 1)
        opener.open.assert_called_once()
        for wrong in ('notificationMessages:send', p.INBOX + ':create', 'workflows/1/nodes:test'):
            with self.assertRaises(ValueError):
                wire.request(wrong, ROOT, values={})
        opener.open.assert_called_once()

    def test_closed_error_headers_body_and_no_content_disclosure(self):
        headers = Message()
        headers['Content-Type'] = 'application/json; charset=utf-8'
        raw = b'{"errors":[{"message":"No permissions","code":"FORBIDDEN"}]}'
        self.assertIsNone(p.parse_reply('myInAppMessages:list', 403, headers, raw, p.BASE, p.BASE))
        for body in (b'{"data":null}', b'{"errors":[]}', b'{"data":{},"errors":[{"message":"Denied"}]}',
                     b'{"errors":[{"message":"Denied","message":"Denied"}]}',
                     p.to_json({'errors': [{'message': MESSAGE}]}).encode(),
                     p.to_json({'errors': [{'message': p.CONTENT}]}).encode()):
            with self.assertRaises(ValueError):
                p.parse_reply('myInAppMessages:list', 401, headers, body, p.BASE, p.BASE)
        for name in ('X-New-Token', 'Set-Cookie', 'Location', 'Content-Encoding'):
            h = deepcopy(headers)
            h[name] = 'blocked'
            with self.assertRaises(ValueError):
                p.parse_reply('myInAppMessages:list', 403, h, raw, p.BASE, p.BASE)
        with self.assertRaises(ValueError):
            p.parse_reply('myInAppMessages:list', 403, headers, raw, p.BASE, p.BASE + 'other')

    def test_owned_list_exact_uuid_and_no_same_role_broad_leak(self):
        client = Mock()
        client.data.return_value = {'messages': [message()]}
        self.assertEqual(p.owned_list(client, ROOT, {MESSAGE: (USER, 'unread', False)}, uuid=MESSAGE)[MESSAGE], message())
        self.assertEqual(json.loads(client.data.call_args.kwargs['query']['filter']), {'id': {'$eq': MESSAGE}})
        with self.assertRaises(ValueError):
            p.owned_list(client, ROOT, {}, uuid=MESSAGE)
        with self.assertRaises(ValueError):
            p.owned_list(client, ROOT, {MESSAGE: (PEER, 'unread', False)})
        client.data.return_value = {'messages': [], 'count': 1}
        with self.assertRaises(ValueError):
            p.owned_list(client, ROOT, {})

    def test_exact_terminal_execution_job_sendlog_and_independent_native_uuid(self):
        before, after, request = synthetic()
        self.assertEqual(p.correlated(before, after, WORK, NODE, request, USER), message())
        for table in ('jobs', p.INBOX, p.SEND_LOGS):
            bad = deepcopy(after)
            bad[table].pop()
            with self.subTest(table=table), self.assertRaises(ValueError):
                p.correlated(before, bad, WORK, NODE, request, USER)
        bad = deepcopy(after)
        bad['executions'][0]['status'] = 0
        self.assertIsNone(p.correlated(before, bad, WORK, NODE, request, USER))

    def test_case_refuses_wrong_owner_link_request_direct_send_duplicate_and_prior_mutation(self):
        old, good, request = synthetic()
        for tbl, field, bad in ((p.INBOX, 'userId', PEER), (p.INBOX, 'id', p.CONTROL_IDS[0]),
                                (p.INBOX, 'status', 'read'), ('executions', 'workflowId', '901'),
                                ('executions', 'context', {'data': request | {'id': '901'}}),
                                ('executions', 'status', True), ('jobs', 'nodeId', '901'),
                                ('jobs', 'executionId', '901'), (p.SEND_LOGS, 'triggerFrom', 'manual'),
                                (p.SEND_LOGS, 'message', p.node(PEER)['config'])):
            modified = deepcopy(good)
            modified[tbl][-1][field] = bad
            with self.subTest(table=tbl, field=field), self.assertRaises(ValueError):
                p.correlated(old, modified, WORK, NODE, request, USER)
        replay = deepcopy(good)
        replay[p.INBOX].append(message('00000000-0000-4000-8000-000000000099'))
        altered_prior = deepcopy(good)
        altered_prior[p.INBOX][0]['status'] = 'read'
        altered_acl = deepcopy(good)
        altered_acl['prior']['test-scope'][0] = 0
        for candidate in (replay, altered_prior, altered_acl):
            with self.assertRaises(ValueError):
                p.correlated(old, candidate, WORK, NODE, request, USER)

    def test_owner_mark_only_permitted_delta(self):
        _, baseline, _ = synthetic()
        marked = deepcopy(baseline)
        marked[p.INBOX][-1]['status'] = 'read'
        marked[p.INBOX][-1]['updatedAt'] = '2030-01-01T00:00:01Z'
        self.assertEqual(p.marked(baseline, marked, message(), USER)['status'], 'read')
        extras = deepcopy(marked)
        extras[p.INBOX][0]['status'] = 'read'
        with self.assertRaises(ValueError):
            p.marked(baseline, extras, message(), USER)
        with self.assertRaises(ValueError):
            p.marked(baseline, baseline, message(), USER)

    def test_pg_observation_fixed_readonly_complete_acl_and_separate_seed(self):
        statement = p.state_sql(USER, PEER)
        self.assertIn('REPEATABLE READ READ ONLY', statement)
        self.assertIn('LIMIT 21', statement)
        self.assertIn('dataSourcesRolesResources', statement)
        self.assertIn('notificationSendLogs', statement)
        self.assertIn('departmentsUsers', statement)
        self.assertNotIn('FROM ONLY public."' + p.REQUESTS + '"', p.state_sql(USER, PEER, before_setup=True))
        self.assertNotIn('password', statement.lower())
        for uid in p.CONTROL_IDS:
            self.assertIn(uid, p.baseline_sql(USER, PEER))
        self.assertNotIn(p.TITLE, p.baseline_sql(USER, PEER))
        for bad in ((USER, USER), ('43', PEER), (True, PEER), (2**53, PEER)):
            with self.assertRaises(ValueError):
                p.baseline_sql(*bad)

    def test_admission_refuses_prior_armed_workflow_or_nonempty_provider_and_acl(self):
        good = [DATABASE, True, True, True, True, True, True, True, True, True]
        p.initial_shape(lambda _: json.dumps(good).encode(), DATABASE)
        for i in range(2, len(good)):
            bad = list(good)
            bad[i] = False
            with self.assertRaises(ValueError):
                p.initial_shape(lambda _: json.dumps(bad).encode(), DATABASE)

    def test_uncertain_private_stop_never_drops_or_releases_marker(self):
        for stop, listener, database in ((False, [], ('1', 0)), (True, [b'listener'], ('1', 0)),
                                         (True, [], ('2', 0)), (True, [], None)):
            with (self.subTest(stop=stop, listener=listener, database=database),
                  patch.object(host,'stop_fixture_unit', return_value=stop),
                  patch.object(host,'listener', return_value=listener),
                  patch.object(host,'database_state', return_value=database),
                  patch.object(host,'postgres') as destroy, patch.object(host,'release_retention') as release):
                with self.assertRaisesRegex(ValueError, 'retained.*no force'):
                    host.finish_workbook({UNIT}, DATABASE, '1', True, True, object())
                destroy.assert_not_called()
                release.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'retention root'):
            host.retention_marker(Path('/tmp/not-a-private-hosted-fixture'))
        script = Path(host.HERE / 'smoke-ci.sh').read_text()
        self.assertLess(script.index('.retain-private-pre-xlsx'), script.index('sudo rm -rf -- "$work"'))

    def test_drain_is_all_target_backends_then_exact_ordinary_drop(self):
        with (patch.object(host,'stop_fixture_unit', return_value=True) as stop,
              patch.object(host,'listener', return_value=[]),
              patch.object(host,'database_state', side_effect=[('1', 1), ('1', 0), None]) as observe,
              patch.object(host,'query', return_value=b'0'),
              patch.object(host,'postgres') as destroy):
            host.retire_workbook({UNIT}, DATABASE, '1', True, True)
        self.assertEqual(observe.call_count, 3)
        stop.assert_called_once_with(UNIT)
        self.assertEqual([call.args[0] for call in destroy.call_args_list], ['dropdb', 'dropuser'])
        self.assertTrue(all(call.args[-1] == DATABASE and '--force' not in call.args for call in destroy.call_args_list))


if __name__ == '__main__':
    unittest.main()
