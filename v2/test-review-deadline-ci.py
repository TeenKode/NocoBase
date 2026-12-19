"""Pure guard tests only; native two-timer evidence is separately mandatory."""
from copy import deepcopy
from email.message import Message
from pathlib import Path
import time
import unittest
from unittest.mock import Mock

import review_block_alert_ci as alert
import review_deadline_ci as p
import review_deadline_runtime_ci as runtime
from pre_review_ci import ROLE


REV, Q, M = '801', '802', '803'
OWNER, OTHER = '4', '5'
TIME = p.Timing.from_pg(1_900_000_000_000)
ROOT = {'role': 'root', 'token': 'unissued-fixture-principal'}
REVIEWER = {'role': ROLE, 'token': 'unissued-fixture-reviewer'}


def shape():
    return {k: [] for k in set(p.GRAPH) | {p.REQUESTS}}


def run(row, clock, ident, status=0, *, reviewed=False):
    due = TIME.t1 if row == p.A else TIME.t0
    return {'id': ident, 'workflowId': REV, 'key': p.WORKFLOW,
            'eventKey': f'{REV}:{row}@{clock}', 'dispatched': True, 'manually': None,
            'parentExecutionId': None, 'reason': None, 'createdAt': p.utc_ms(clock), 'startedAt': p.utc_ms(clock),
            'status': status, 'context': {'date': p.utc_ms(clock), 'data': {
                'id': row, 'state': p.REVIEWED if reviewed else p.PENDING, 'dueAt': p.utc_ms(due)}}}


def qjob(ident, r, status):
    return {'id': ident, 'executionId': r['id'], 'nodeId': Q, 'nodeKey': p.QUERY,
            'upstreamId': None, 'status': status,
            'result': None if status < 0 else r['context']['data']}


def stale():
    before = shape()
    after = deepcopy(before)
    one = run(p.A, TIME.t0, '1001', -1)
    two = run(p.B, TIME.t0, '1002', -1, reviewed=True)
    after['executions'] = [one, two]
    after['jobs'] = [qjob('1011', one, -1), qjob('1012', two, -1)]
    return before, after


def live(previous, status=0):
    newer = deepcopy(previous)
    r = run(p.A, TIME.t1, '1003', status)
    query = qjob('1013', r, 1)
    result = None if status == 0 else {'handoff': {}, '_': 'take'}
    manual = {'id': '1014', 'executionId': '1003', 'upstreamId': '1013', 'nodeKey': p.MANUAL, 'nodeId': M,
              'status': status, 'result': result}
    task = {'id': '1020', 'title': p.TITLE, 'workflowId': REV, 'nodeId': M, 'executionId': r['id'],
            'jobId': manual['id'], 'userId': OWNER, 'status': status, 'result': result}
    newer['executions'].append(r)
    newer['jobs'].extend((query, manual))
    newer[p.TASKS].append(task)
    return newer


class DeadlineGuards(unittest.TestCase):
    def test_one_shot_stock_date_field_not_interval_or_manual(self):
        self.assertEqual(p.schedule()['config'],
                         {'mode': 1, 'collection': 'main:' + p.REQUESTS, 'startsOn': {'field': 'dueAt', 'offset': 0}})
        self.assertIs(p.schedule()['sync'], False)
        self.assertIs(p.schedule()['enabled'], False)
        predicate = p.live_query()['config']
        self.assertIs(predicate['failOnEmpty'], True)
        self.assertIs(predicate['multiple'], False)
        self.assertEqual(predicate['params']['filter']['$and'], [
            {'id': {'$eq': '{{$context.data.id}}'}}, {'state': {'$eq': p.PENDING}}, {'dueAt': {'$eq': '{{$context.date}}'}},
        ])
        self.assertEqual(p.take_task(OWNER)['config']['assignees'], [OWNER])
        self.assertEqual(p.take_task(int(OWNER))['config']['assignees'], [int(OWNER)])
        for bad in (True, '0', 2**53, '01', {'filter': {'id': OWNER}}):
            with self.assertRaises(ValueError):
                p.take_task(bad)

    def test_exact_real_worker_window_budget_and_whole_utc_ms(self):
        now = time.monotonic()
        self.assertLessEqual(runtime.admit_clock({runtime.STAMP: str(int(now * 1e6)).encode()}), time.monotonic())
        TIME.within_app(now - 1.0, TIME.t0 - 12000)
        for old in (now + 10.0, now - 230.0):
            with self.assertRaises(ValueError):
                TIME.within_app(old, TIME.t0 - 12000)
        for bogus in (b'0', b'-3', None, b'not-a-clock'):
            with self.assertRaises(ValueError):
                runtime.admit_clock({runtime.STAMP: bogus})
        self.assertEqual(p.epoch_of(p.utc_ms(TIME.t0)), TIME.t0)
        for want in (TIME.t0 + 10, False, 'date', -1000):
            with self.assertRaises(ValueError):
                p.utc_ms(want)

    def test_observed_two_old_negative_events_not_absence(self):
        before, after = stale()
        self.assertFalse(p.stale_events(before, before, REV, Q, TIME))
        self.assertTrue(p.stale_events(before, after, REV, Q, TIME))
        for select, field, value in (
            ('executions', 'status', -2), ('executions', 'status', 1), ('executions', 'manually', True),
            ('executions', 'eventKey', 'random-simulated-fire'), ('executions', 'createdAt', p.utc_ms(TIME.t0 - 1000)),
            ('jobs', 'result', {'id': p.A}), ('jobs', 'status', 1), ('jobs', 'nodeId', M),
        ):
            bad = deepcopy(after)
            bad[select][0][field] = value
            with self.subTest(select=select, field=field), self.assertRaises(ValueError):
                p.stale_events(before, bad, REV, Q, TIME)
        bad = deepcopy(after)
        bad['executions'][0]['context']['data']['dueAt'] = p.utc_ms(TIME.t0)
        with self.assertRaises(ValueError):
            p.stale_events(before, bad, REV, Q, TIME)
        bad = deepcopy(after)
        bad[p.TASKS].append({'id': '9'})
        with self.assertRaises(ValueError):
            p.stale_events(before, bad, REV, Q, TIME)

    def test_wrong_prior_context_state_or_an_opaque_number_alias_cannot_pass(self):
        before, accepted = stale()
        bad = deepcopy(accepted)
        bad['executions'][1]['context']['data']['state'] = p.PENDING
        with self.assertRaises(ValueError):
            p.stale_events(before, bad, REV, Q, TIME)
        bad = deepcopy(accepted)
        bad['executions'][1]['context']['data']['id'] = int(p.B)
        self.assertEqual(float(p.A), float(p.B))
        with self.assertRaises(ValueError):
            p.stale_events(before, bad, REV, Q, TIME)
        bad = deepcopy(accepted)
        bad['executions'][0]['eventKey'] = bad['executions'][1]['eventKey']
        with self.assertRaises(ValueError):
            p.stale_events(before, bad, REV, Q, TIME)

    def test_positive_link_binds_exact_elapsed_event_job_and_one_persisted_task(self):
        _, previous = stale()
        self.assertIsNone(p.live_event(previous, previous, REV, (Q, M), TIME, OWNER, 0))
        accepted = live(previous)
        self.assertEqual(p.live_event(previous, accepted, REV, (Q, M), TIME, OWNER, 0)[-1]['id'], '1020')
        self.assertEqual(p.live_event(previous, live(previous, 1), REV, (Q, M), TIME, OWNER, 1)[-1]['status'], 1)
        for table, field, other in (('jobs', 'upstreamId', '1012'), ('jobs', 'executionId', '1002'),
                                    (p.TASKS, 'userId', OTHER), (p.TASKS, 'workflowId', '999'),
                                    (p.TASKS, 'jobId', '1013'), ('executions', 'workflowId', '999')):
            bad = deepcopy(accepted)
            bad[table][-1][field] = other
            with self.subTest(table=table, field=field), self.assertRaises(ValueError):
                p.live_event(previous, bad, REV, (Q, M), TIME, OWNER, 0)
        absent = deepcopy(accepted)
        absent[p.TASKS].clear()
        self.assertIsNone(p.live_event(previous, absent, REV, (Q, M), TIME, OWNER, 0))

    def test_source_edit_changes_only_intended_state_or_due(self):
        before = shape()
        a = {'id': int(p.A), 'state': p.PENDING, 'dueAt': p.utc_ms(TIME.t0), 'createdAt': 'first'}
        b = a | {'id': int(p.B)}
        before[p.REQUESTS] = [a, b]
        after = deepcopy(before)
        after[p.REQUESTS] = [a | {'dueAt': p.utc_ms(TIME.t1)}, b | {'state': p.REVIEWED}]
        p.only_expected_edits(before, after, TIME)
        bad = deepcopy(after)
        bad[p.REQUESTS][1]['createdAt'] = 'changed'
        with self.assertRaises(ValueError):
            p.only_expected_edits(before, bad, TIME)
        precise = deepcopy(after)
        precise[p.REQUESTS][0]['dueAt'] = p.utc_ms(TIME.t1).replace('.000Z', '.000001Z')
        # Stock date rendering rounds this away on the wire; the physical
        # proof must still refuse the extra PostgreSQL microsecond.
        with self.assertRaises(ValueError):
            p.only_expected_edits(before, precise, TIME)

    def test_arm_and_disarm_admit_only_own_enabled_timestamp_delta(self):
        earlier = {'id': '11', 'key': 'earlier-manual', 'enabled': False, 'config': {'original': True}}
        earlier_alert = {'id': '12', 'key': 'earlier-alert', 'enabled': False, 'config': {'fixed': 'channel'}}
        own = p.schedule() | {'id': REV, 'current': True, 'updatedAt': 'setup'}
        prior = {'workflows': [earlier, earlier_alert, own]}
        armed = {'workflows': [earlier, earlier_alert, own | {'enabled': True, 'updatedAt': 'armed'}]}
        p.workflow_toggle(prior, armed, REV, True)
        p.workflow_toggle(armed, prior, REV, False)
        for basis, target, enabled in ((prior, armed, True), (armed, prior, False)):
            for fault in ('other-mutated', 'other-deleted', 'extra', 'own-mutated', 'duplicate'):
                changed = deepcopy(target)
                if fault == 'other-mutated':
                    changed['workflows'][0]['config']['original'] = False
                elif fault == 'other-deleted':
                    del changed['workflows'][1]
                elif fault == 'extra':
                    changed['workflows'].append(earlier | {'id': '13'})
                elif fault == 'own-mutated':
                    changed['workflows'][-1]['sync'] = True
                else:
                    changed['workflows'].append(changed['workflows'][0])
                with self.subTest(enabled=enabled, fault=fault), self.assertRaises(ValueError):
                    p.workflow_toggle(basis, changed, REV, enabled)

    def test_query_inventory_read_only_and_keeps_prior_notification_and_both_acls(self):
        q = p.inventory_sql()
        for token in ('REPEATABLE READ READ ONLY', 'FROM ONLY public."notificationInAppMessages"',
                      'FROM ONLY public."notificationSendLogs"', 'FROM ONLY public."dataSourcesRolesResources"',
                      'FROM ONLY public."rolesResources"', 'LIMIT 129'):
            self.assertIn(token, q)
        self.assertNotIn('INSERT', q)
        self.assertNotIn('email', q)
        self.assertNotIn('FROM ONLY public."' + p.REQUESTS + '"', p.inventory_sql(before_setup=True))

    def test_private_gateway_closed_and_no_manual_schedule_or_notification_action(self):
        conf = runtime.gateway_config(Path('/opt/test-private'))
        for name in p.READ | p.WRITE:
            self.assertIn('location = /api/' + name, conf)
        for bad in ('workflows:execute', 'workflows:trigger', 'executions:retry', 'notificationMessages:send',
                    'notificationChannels:create', '/ws', 'auth:signIn'):
            self.assertNotIn(bad, conf)
        self.assertIn('listen 127.0.0.1:18443 ssl;', conf)
        self.assertIn('proxy_next_upstream off;', conf)

    def test_owner_one_shot_guard_consumed_before_uncertain_transport(self):
        fake = Mock()
        fake.open.side_effect = OSError('internal transport')
        case = p.Wire(fake)
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, 'no replay'):
                case.data(p.TASKS + ':submit', REVIEWER, values={'result': {'_': 'take'}}, status=(202,), take=True)
        fake.open.assert_called_once()
        with self.assertRaises(ValueError):
            case.data('workflows:execute', ROOT, values={})
        fake.open.assert_called_once()

    def test_complete_exact_native_lists_and_failure_bodies_do_not_leak(self):
        headers = Message()
        headers['Content-Type'] = 'application/json; charset=utf-8'
        def wire(result):
            return alert.to_json(result).encode()
        action = p.TASKS + ':listMine'
        accepted = {'data': [], 'meta': {'hasNext': False, 'page': 1, 'pageSize': 8}}
        self.assertEqual(p.reply(action, 200, headers, wire(accepted), alert.BASE, alert.BASE, ()), [])
        for wrong in ({'data': [], 'meta': {'hasNext': True, 'page': 1, 'pageSize': 8}},
                      {'data': [], 'meta': {'hasNext': 0, 'page': 1, 'pageSize': 8}},
                      {'data': [], 'meta': {'hasNext': False, 'page': 2, 'pageSize': 8}},
                      {'data': [], 'meta': {'hasNext': False, 'page': 1, 'pageSize': 8}, 'task': '<fixture>'}):
            with self.assertRaises(ValueError):
                p.reply(action, 200, headers, wire(wrong), alert.BASE, alert.BASE, ())
        self.assertIsNone(p.reply(action, 403, headers, wire({'errors': [{'message': 'No permissions'}]}),
                                  alert.BASE, alert.BASE, (p.A,)))
        with self.assertRaises(ValueError):
            p.reply(action, 403, headers, wire({'errors': [{'message': p.A}]}), alert.BASE, alert.BASE, (p.A,))


if __name__ == '__main__':
    unittest.main()
