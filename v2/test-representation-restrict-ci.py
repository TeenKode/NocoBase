"""Fail-closed contracts for the native representation deletion rehearsal."""
from copy import deepcopy
from email.message import Message
from io import BytesIO
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit

import representation_restrict_ci as ci


ENV = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'OTKRYTIE_TEST_VERIFY_HTTPS': '1',
       'NOCOBASE_TEST_HTTPS_CA': '/opt/otkrytie-v2-ci.A1b2C3/replacement.crt'}
ROOT = 'private-strict-test-bearer'
ERR = {'errors': [{'message': 'RESTRICT'}]}


class Response(BytesIO):
    def geturl(self):
        return self.url


class Stock:
    """HTTP-boundary test double, not implementation or runtime evidence."""

    def __init__(self, fault=None):
        self.fault, self.wire, self.deletes = fault, [], []
        self.people = {
            '12': {'id': 12, 'title': 'Synthetic unrelated person', 'createdAt': 'untouched'},
            '13': {'id': '13', 'title': 'Synthetic unaffected representative', 'createdAt': 'untouched'},
        }
        self.periods = {'18': {'id': 18, 'title': 'Synthetic unrelated history', 'personId': 12,
                              'representativeId': '13', 'startsOn': '2025-09-01'}}
        self.fields = [dict(name=name, collectionName=ci.PERIODS, interface='m2o', type='belongsTo',
                            onDelete='RESTRICT', target=ci.PEOPLE, targetKey='id', foreignKey=key)
                       for name, key in (('person', 'personId'), ('representative', 'representativeId'))]

    def native(self, **override):
        return SimpleNamespace(**({'BASE': ci.BASE, 'CA': ENV['NOCOBASE_TEST_HTTPS_CA'], 'opener': self} | override))

    def open(self, request, *, timeout):
        self.wire.append(request)
        action = urlsplit(request.full_url).path.removeprefix('/api/')
        query = {key: values[0] for key, values in parse_qs(urlsplit(request.full_url).query).items()}
        body = json.loads(request.data) if request.data else None
        status, mime, address = 200, 'application/json; charset=utf-8', request.full_url
        if action == ci.METADATA:
            fields = deepcopy(self.fields)
            if self.fault == 'bad link':
                fields[-1]['onDelete'] = 'SET NULL'
            if self.fault == 'metadata drift' and len(self.deletes) == 4:
                fields[-1]['targetKey'] = 'wrong'
            payload = {'data': {'name': ci.PERIODS, 'fields': fields}}
        elif action in ci.CREATE:
            row = deepcopy(body) | {'createdAt': 'unchanged', 'updatedAt': 'unchanged'}
            rows = self.people if action == ci.PEOPLE + ':create' else self.periods
            rows[row['id']] = deepcopy(row)
            if self.fault == 'swapped endpoints' and action == ci.PERIODS + ':create':
                rows[row['id']].update(personId=ci.B, representativeId=ci.A)
            payload = {'data': row}
        elif action in ci.READ:
            rows = deepcopy(list((self.people if action == ci.PEOPLE + ':list' else self.periods).values()))
            if 'filter' in query:
                keys = json.loads(query['filter'])['id']['$in']
                rows = [row for row in rows if row['id'] in keys]
                if self.fault == 'incomplete mixed selector':
                    rows = [row for row in rows if row['id'] != ci.C]
            if self.fault == 'duplicate baseline' and not self.deletes:
                rows += rows[:1]
            if self.fault == 'unsafe numeric baseline' and not self.deletes:
                rows[0]['id'] = int(ci.A)
            payload = {'data': rows, 'meta': {'count': len(rows), 'page': 1, 'pageSize': ci.SIZE,
                                               'totalPage': int(bool(rows))}}
            if self.fault == 'truncated baseline':
                payload['meta']['count'] += ci.SIZE
        elif action == ci.DESTROY:
            self.deletes.append(query)
            if query == {'filterByTk': ci.C}:
                if self.fault != 'no deletion':
                    self.people.pop(ci.C)
                payload = {'data': True if self.fault == 'boolean success' else 1}
            else:
                status, payload = 500, deepcopy(ERR)
                if self.fault == 'generic error':
                    payload = {'errors': [{'message': 'private database details'}]}
                elif self.fault == 'auth error':
                    status = 401
                elif self.fault == 'error with data':
                    payload['data'] = {'secret': ROOT}
                elif self.fault == 'lost response':
                    raise URLError(ROOT)
                elif self.fault == 'wrong media':
                    mime = 'text/html'
                elif self.fault == 'changed address':
                    address += '&redirected=true'
                elif self.fault == 'wrong representative denial' and query.get('filterByTk') == ci.B:
                    status = 200
                elif self.fault == 'history changed':
                    self.periods[ci.EDGE]['endsBefore'] = '2028-01-01'
                elif self.fault == 'unrelated row changed':
                    self.people['12']['createdAt'] = 'not preserved'
                elif self.fault == 'mixed partial delete' and 'filter' in query:
                    self.people.pop(ci.C)
        else:
            raise AssertionError('unexpected fake action')
        headers = Message()
        headers['Content-Type'] = mime
        raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        if status >= 400:
            raise HTTPError(address, status, 'fixed fake status', headers, BytesIO(raw))
        response = Response(raw)
        response.url, response.headers, response.status = address, headers, status
        return response


class RestrictTests(unittest.TestCase):
    def run_fixture(self, stock, **override):
        with patch.dict(os.environ, ENV, clear=True):
            ci.exercise(stock.native(**override), ROOT)

    def test_positive_wire_and_complete_preservation(self):
        stock = Stock()
        with patch('builtins.print') as marker:
            self.run_fixture(stock)
        marker.assert_called_once()
        actions = [urlsplit(item.full_url).path for item in stock.wire]
        self.assertEqual(actions[0], '/api/' + ci.METADATA)
        self.assertEqual(actions[-1], '/api/' + ci.METADATA)
        self.assertEqual([a for a, req in zip(actions, stock.wire, strict=True) if req.method == 'POST'], [
            '/api/schoolPeople:create', '/api/schoolPeople:create', '/api/schoolPeople:create',
            '/api/schoolRepresentationPeriods:create', *['/api/schoolPeople:destroy'] * 4,
        ])
        self.assertEqual(stock.deletes, [{'filterByTk': ci.A}, {'filterByTk': ci.B},
                                         {'filter': ci.mixed_filter()}, {'filterByTk': ci.C}])
        reads_with_filter = [item for item in stock.wire if item.method == 'GET' and 'filter=' in item.full_url]
        self.assertEqual(len(reads_with_filter), 1)
        self.assertEqual(json.loads(parse_qs(urlsplit(reads_with_filter[0].full_url).query)['filter'][0]),
                         {'id': {'$in': [ci.A, ci.C]}})
        mixed_write = next(item for item in stock.wire if item.method == 'POST' and 'filter=' in item.full_url)
        self.assertLess(stock.wire.index(reads_with_filter[0]), stock.wire.index(mixed_write))
        self.assertEqual(float(ci.A), float(ci.C))
        self.assertEqual(set(stock.people), {'12', '13', ci.A, ci.B})
        self.assertEqual(set(stock.periods), {'18', ci.EDGE})
        for req in stock.wire:
            self.assertTrue(req.full_url.startswith(ci.BASE))
            self.assertEqual(req.get_header('X-role'), 'root')
            self.assertEqual(req.get_header('X-data-source'), 'main')
            self.assertEqual(req.get_header('Authorization'), 'Bearer ' + ROOT)
            if req.full_url.startswith(ci.BASE + ci.DESTROY):
                self.assertEqual(req.data, b'{}')

    def test_bad_authority_and_scope_never_send_delete(self):
        for wrong in ({'BASE': 'http://127.0.0.1:13000/api/'}, {'BASE': 'https://example.test/api/'},
                      {'CA': '/opt/otkrytie-v2-ci.A1b2C3/trusted.crt'}):
            stock = Stock()
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'not the owned'):
                self.run_fixture(stock, **wrong)
            self.assertEqual(stock.wire, [])
        stock = Stock()
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(ValueError, 'not the owned'):
            ci.exercise(stock.native(), ROOT)
        self.assertEqual(stock.wire, [])
        api = ci.Api(stock, ROOT)
        for query in (None, {'filterByTk': 1}, {'filterByTk': ci.A}, {'filterByTk': ci.C, 'force': 'true'},
                      {'filter': '{"id":{"$in":[]}}'}):
            with self.subTest(query=query), self.assertRaisesRegex(ValueError, 'out-of-fixture'):
                api.request(ci.DESTROY, query=query)
        with self.assertRaisesRegex(ValueError, 'out-of-fixture'):
            api.request(ci.DESTROY, query={'filterByTk': ci.C}, expected=500)
        self.assertEqual(stock.wire, [])

    def test_drift_in_metadata_or_baseline_stops_before_fixture_writes(self):
        for fault in ('bad link', 'duplicate baseline', 'unsafe numeric baseline', 'truncated baseline', 'ID collision'):
            stock = Stock(fault)
            if fault == 'ID collision':
                stock.people[ci.C] = {'id': ci.C, 'title': 'previous unrelated'}
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.run_fixture(stock)
            self.assertTrue(stock.wire and all(item.method == 'GET' for item in stock.wire))

    def test_wrong_persisted_edge_starts_no_deletion(self):
        stock = Stock('swapped endpoints')
        with self.assertRaisesRegex(ValueError, 'unverified exact fixture'):
            self.run_fixture(stock)
        self.assertEqual(stock.deletes, [])

    def test_transport_acl_generic_or_leaking_errors_are_not_restrict(self):
        for fault in ('generic error', 'auth error', 'error with data', 'lost response', 'wrong media',
                      'changed address'):
            stock = Stock(fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError) as failure:
                self.run_fixture(stock)
            self.assertNotIn(ROOT, str(failure.exception))
            self.assertNotIn('private database details', str(failure.exception))
            self.assertEqual(stock.deletes, [{'filterByTk': ci.A}])

    def test_exact_refusal_does_not_mask_changes_or_skip_second_endpoint(self):
        for fault, attempts in (('history changed', 1), ('unrelated row changed', 1),
                                ('wrong representative denial', 2), ('mixed partial delete', 3)):
            stock = Stock(fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.run_fixture(stock)
            self.assertEqual(len(stock.deletes), attempts)
            self.assertIn(ci.A, stock.people)  # only the test double's intentional changes occurred

    def test_mixed_must_match_both_and_control_must_really_remove_one(self):
        for fault, attempts in (('incomplete mixed selector', 2), ('no deletion', 4),
                                ('boolean success', 4), ('metadata drift', 4)):
            stock = Stock(fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.run_fixture(stock)
            self.assertEqual(len(stock.deletes), attempts)

    def test_private_json_requires_a_bounded_unique_well_formed_envelope(self):
        for raw in (b'{"errors":[{"message":"secret","message":"RESTRICT"}]}', b'{"extra":NaN}',
                    b'{"extra":1e400}', b'{"extra":"\xff"}', b'[]', b'', b' ' * (ci.LIMIT + 1)):
            with self.subTest(length=len(raw)), self.assertRaisesRegex(ValueError, 'invalid private JSON') as err:
                ci.private_json(raw)
            self.assertNotIn('secret', str(err.exception))


if __name__ == '__main__':
    unittest.main()
