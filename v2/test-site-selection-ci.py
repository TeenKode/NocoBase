"""Fail-closed site selection rehearsal contracts, without starting a service."""
from copy import deepcopy
from email.message import Message
import io
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit

import site_selection_ci as ci


OS_GUARD = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted', 'OTKRYTIE_TEST_VERIFY_HTTPS': '1'}
SCHEMA, PAGE, TAB = 's' * 11, 'p' * 11, 't' * 11
ROOT, READER = 'root-ci-in-memory', 'reader-ci-in-memory'


def tree():
    action = {'uid': 'a' * 11, 'use': 'BulkUpdateActionModel', 'stepParams': {
        'assignSettings': {'updateMode': {'value': 'selected'}, 'confirm': dict(ci.CONFIRM),
                           'assignFieldValues': {'assignedValues': {'published': True}}},
        'apply': {'apply': {'assignedValues': {'published': True}}},
    }}
    inverse = deepcopy(action)
    inverse['uid'] = 'z' * 11
    inverse['stepParams']['assignSettings']['confirm'] = dict(ci.INVERSE_CONFIRM)
    inverse['stepParams']['assignSettings']['assignFieldValues']['assignedValues']['published'] = False
    inverse['stepParams']['apply']['apply']['assignedValues']['published'] = False
    table = {'uid': 'b' * 11, 'use': 'TableBlockModel', 'stepParams': {
        'tableSettings': {'enableRowSelection': {'enableRowSelection': True}},
        'resourceSettings': {'init': {'dataSourceKey': 'main', 'collectionName': 'schoolSites'}},
    }, 'subModels': {'actions': [action, inverse, {'uid': 'd' * 11, 'use': 'BulkDeleteActionModel'}]}}
    grid = {'uid': 'g' * 11, 'use': 'BlockGridModel', 'subModels': {'items': [table]}}
    tab = {'uid': TAB, 'use': 'RootPageTabModel', 'subModels': {'grid': grid}}
    return {'target': {'kind': 'page', 'locator': {'pageSchemaUid': SCHEMA}}, 'tree': {
        'uid': PAGE, 'use': 'RootPageModel', 'subModels': {'tabs': [tab]}}}


def page(rows, count=None):
    n = len(rows) if count is None else count
    return {'data': deepcopy(rows), 'meta': {
        'page': 1, 'pageSize': ci.SIZE, 'count': n, 'totalPage': (n + ci.SIZE - 1) // ci.SIZE}}


def headers():
    h = Message()
    h['Content-Type'] = 'application/json; charset=utf-8'
    return h


class Response(io.BytesIO):
    def __init__(self, request, values, *, url=None, status=200, mime=None):
        super().__init__(json.dumps(values).encode('ascii'))
        self.url, self.code, self.headers = url or request.full_url, status, headers()
        if mime:
            self.headers.replace_header('Content-Type', mime)

    def geturl(self):
        return self.url


class Native:
    BASE, CA = ci.BASE, 'owned synthetic trust'
    root = ROOT

    def __init__(self, *, fault=None):
        self.fault = fault
        self.opener = SimpleNamespace(open=self.open)
        self.routes = {'81': {'id': '81', 'title': ci.CATALOG_TITLE, 'type': 'flowPage', 'schemaUid': 'o' * 11}}
        self.roles = [{'name': name, 'allowConfigure': False, 'allowNewMenu': name in ci.STANDARD_AUTO_MENUS}
                      for name in ('root', 'admin', 'member', ci.READER)]
        self.sites = {
            '10': {'id': '10', 'title': 'visible control', 'published': True},
            '11': {'id': '11', 'title': 'hidden control', 'published': False},
            '12': {'id': '12', 'title': 'linked control', 'published': False, 'organizationId': '30', 'departmentId': '31'},
        }
        self.old_surface = {'tree': {'uid': 'q' * 11}}
        self.surface = tree()
        self.writes, self.reads, self.requests = [], [], []
        self.links = {r['name']: {'81'} for r in self.roles}

    def call(self, action, *, token, role, query=None, values=None, with_payload=False, expected=(200,)):
        if values is not None:
            self.writes.append((action, deepcopy(values)))
        else:
            self.reads.append((action, role))
        if action == 'roles:check':
            return {'role': ci.READER, 'allowAll': False, 'allowConfigure': False}
        if action == 'flowSurfaces:get':
            return deepcopy(self.old_surface if query['pageSchemaUid'] == 'o' * 11 else self.surface)
        if action == 'flowSurfaces:applyBlueprint':
            route = {'id': '82', 'title': values['page']['title'], 'type': 'flowPage',
                     'schemaUid': SCHEMA, 'menuSchemaUid': 'm' * 11, 'parentId': None,
                     'enableTabs': False, 'hideInMenu': True}
            tab = {'id': '83', 'title': ci.TAB, 'type': 'tabs', 'schemaUid': TAB, 'parentId': '82', 'hidden': True}
            self.routes |= {'82': route, '83': tab}
            self.links['admin'].update(('82', '83'))
            if self.fault == 'replace':
                self.routes['81']['title'] = 'old altered'
            elif self.fault == 'auto-leak':
                self.links[ci.READER].add('82')
            elif self.fault == 'saved-all':
                table = self.surface['tree']['subModels']['tabs'][0]['subModels']['grid']['subModels']['items'][0]
                table['subModels']['actions'][0]['stepParams']['assignSettings']['updateMode']['value'] = 'all'
            return {'mode': 'create', 'version': '1', 'target': {'pageSchemaUid': SCHEMA, 'pageUid': PAGE}}
        if action == 'schoolSites:create':
            self.sites[values['id']] = dict(values, createdAt='before', updatedAt='before')
            return deepcopy(self.sites[values['id']])
        if action == 'desktopRoutes:list':
            return page(list(self.routes.values()), count=ci.SIZE + 1 if self.fault == 'truncated' else None)
        if action == 'roles:list':
            return page(self.roles)
        if action.endswith('/desktopRoutes:list'):
            return page([self.routes[k] for k in self.links[action.split('/')[1]]])
        if action == f'roles/{ci.READER}/resources:list':
            return page([{'id': '17', 'name': ci.SITES, 'dataSourceKey': 'main', 'usingActionsConfig': True,
                          'actions': [{'name': 'view', 'fields': ['id', 'title'], 'scopeId': '88'}]}])
        if action == 'dataSources/main/rolesResourcesScopes:list':
            return page([{'id': '88', 'scope': {'published': {'$eq': True}}}])
        if action == 'schoolSites:list':
            rows = list(self.sites.values())
            if role == ci.READER:
                rows = [{'id': row['id'], 'title': row['title']} for row in rows if row['published']]
                if self.fault == 'reader-field-leak' and len(rows) > 1:
                    rows[0]['code'] = 'mock excluded field'
            return page(rows)
        raise AssertionError('Unexpected local fixture call')

    def open(self, request, *, timeout):
        role = request.get_header('X-role')
        published = json.loads(request.data)['published']
        ids = json.loads(parse_qs(urlsplit(request.full_url).query)['filter'][0])['$and'][0]['id']['$in']
        self.requests.append((role, published, ids, request))
        if role != 'root':
            if role == ci.READER and (self.fault == 'reader-mutation' or
                                      self.fault == 'visible-reader-mutation' and published is False):
                self.sites[ids[0]]['published'] = published
            raise HTTPError(request.full_url, 401 if role is None else 403, '', headers(),
                            io.BytesIO(b'{"errors":[{"message":"Denied"}]}'))
        for key in ids:
            self.sites[key].update(published=published, updatedAt='changed')
        if self.fault == 'uncertain':
            raise URLError('must not appear in diagnostics')
        if self.fault == 'scope-wide':
            self.sites[ci.DECOY]['published'] = True
        return Response(request, {'data': [self.sites[key] for key in ids]})


class SiteTests(unittest.TestCase):
    def run_fixture(self, native):
        with patch.dict(os.environ, OS_GUARD), patch.object(ci.secrets, 'token_hex', return_value='1' * 16):
            ci.exercise(native, ROOT, READER, native.sites['10'], native.sites['11'])

    def test_exact_fixed_wire_and_permission_denial_paths(self):
        native = Native()
        with patch('builtins.print') as marker:
            self.run_fixture(native)
        marker.assert_called_once()
        recorded = native.requests
        self.assertEqual([(role, flag, ids) for role, flag, ids, _ in recorded], [
            (ci.READER, True, list(ci.SELECTED)), (None, True, list(ci.SELECTED)),
            ('root', True, list(ci.SELECTED)), (ci.READER, False, list(ci.SELECTED)),
            ('root', False, list(ci.SELECTED)),
        ])
        self.assertEqual([w for w, _ in native.writes], ['flowSurfaces:applyBlueprint', *['schoolSites:create'] * 3])
        all_requests = [req for _, _, _, req in recorded]
        self.assertEqual(len({req.full_url for req in all_requests}), 1)
        self.assertEqual(len({req.data for req in all_requests[:3]}), 1)
        self.assertEqual(all_requests[3].data, all_requests[4].data)
        for req in all_requests:
            self.assertEqual(req.method, 'POST')
            self.assertEqual(req.get_header('X-data-source'), 'main')
            self.assertEqual(set(parse_qs(urlsplit(req.full_url).query)), {'filter'})
            self.assertNotIn('forceUpdate', req.full_url)
            self.assertNotIn(ci.DECOY, req.full_url)
            self.assertEqual(set(json.loads(req.data)), {'published'})

    def test_preflight_incomplete_inventory_prevents_all_writes(self):
        native = Native(fault='truncated')
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.run_fixture(native)
        self.assertEqual(native.writes, [])
        self.assertEqual(native.requests, [])

    def test_collision_or_non_hosted_path_cannot_author_or_update(self):
        native = Native()
        native.routes['91'] = {'id': '91', 'title': ci.PAGE_PREFIX + '1' * 16, 'type': 'link'}
        with self.assertRaisesRegex(ValueError, 'title already exists'):
            self.run_fixture(native)
        with patch.dict(os.environ, {'OTKRYTIE_TEST_VERIFY_HTTPS': '0'}):
            with self.assertRaisesRegex(ValueError, 'not the owned'):
                ci.exercise(native, ROOT, READER, native.sites['10'], native.sites['11'])
        self.assertEqual(native.writes + native.requests, [])

    def test_authoring_drift_never_reapplies_or_starts_any_site_writes(self):
        for fault in ('replace', 'auto-leak', 'saved-all'):
            with self.subTest(fault=fault):
                native = Native(fault=fault)
                with self.assertRaises(ValueError):
                    self.run_fixture(native)
                self.assertEqual([w for w, _ in native.writes], ['flowSurfaces:applyBlueprint'])
                self.assertEqual(native.requests, [])

    def test_api_uncertainty_overbroad_scope_or_reader_leak_never_replays_or_inverts(self):
        for fault, attempted in (('uncertain', 3), ('scope-wide', 3), ('reader-field-leak', 3), ('reader-mutation', 1)):
            with self.subTest(fault=fault):
                native = Native(fault=fault)
                with self.assertRaises(ValueError) as failure:
                    self.run_fixture(native)
                self.assertNotIn('must not appear', str(failure.exception))
                self.assertEqual(len(native.requests), attempted)
                self.assertTrue(all(published for _, published, _, _ in native.requests))

    def test_visible_reader_inverse_denial_is_proven_without_ignoring_a_write(self):
        native = Native(fault='visible-reader-mutation')
        with self.assertRaisesRegex(ValueError, 'untouched site changed'):
            self.run_fixture(native)
        self.assertEqual([(r, v) for r, v, _, _ in native.requests],
                         [(ci.READER, True), (None, True), ('root', True), (ci.READER, False)])

    def test_settings_require_model_location_database_exact_booleans_and_literal_values(self):
        good = tree()
        ci.saved_settings(good, SCHEMA, PAGE, TAB)
        anchored = tree()
        anchored['tree']['subModels']['tabs'][0]['use'] = 'RouteModel'
        ci.saved_settings(anchored, SCHEMA, PAGE, TAB)
        anchored['tree']['subModels']['tabs'][0]['use'] = 'CustomRuntime'
        with self.assertRaisesRegex(ValueError, 'expected stock model'):
            ci.saved_settings(anchored, SCHEMA, PAGE, TAB)
        for bad_setting in (None, False, 1, 'true'):
            bad = tree()
            table = bad['tree']['subModels']['tabs'][0]['subModels']['grid']['subModels']['items'][0]
            table['stepParams']['tableSettings']['enableRowSelection']['enableRowSelection'] = bad_setting
            with self.assertRaisesRegex(ValueError, 'row selection'):
                ci.saved_settings(bad, SCHEMA, PAGE, TAB)
        table = good['tree']['subModels']['tabs'][0]['subModels']['grid']['subModels']['items'][0]
        table['subModels']['actions'][0]['stepParams']['apply']['apply']['assignedValues'] = {'published': 1}
        with self.assertRaisesRegex(ValueError, 'literal'):
            ci.saved_settings(good, SCHEMA, PAGE, TAB)

    def test_response_rejects_incorrect_scope_non_acl_denial_and_duplicate_fields(self):
        for status, payload in [(400, {'errors': [{'message': 'Not ACL'}]}),
                                (403, {'errors': [{'message': 'Denied'}], 'data': []}),
                                (403, {'errors': [{'message': 'Denied', 'data': {'leak': True}}]}),
                                (200, {'data': []})]:
            with self.subTest(status=status, payload=payload):
                opener = Mock()
                opener.open.side_effect = lambda request, timeout: Response(request, payload, status=status)
                with self.assertRaises(ValueError):
                    ci.stock_update(opener, READER, ci.READER, True)
                opener.open.assert_called_once()
        with self.assertRaises(ValueError):
            ci.private_json(b'{"data":[],"data":[]}')

    def test_readback_requires_true_boolean_unchanged_links_and_unselected_rows(self):
        before = {key: {'published': False, 'organizationId': '7', 'updatedAt': 'before'} for key in ci.CODES}
        good = deepcopy(before)
        for key in ci.SELECTED:
            good[key].update(published=True, updatedAt='after')
        ci.compare_sites(before, good, selected=True)
        for key, change in [(ci.SELECTED[0], {'published': 1}), (ci.SELECTED[0], {'organizationId': '8'}),
                            (ci.DECOY, {'updatedAt': 'after'}), (ci.DECOY, {'published': True})]:
            bad = deepcopy(good)
            bad[key].update(change)
            with self.assertRaises(ValueError):
                ci.compare_sites(before, bad, selected=True)

    def test_browser_uses_only_two_stock_gestures_after_the_unchanged_api_cycle(self):
        f = Native()
        calls = []
        def gesture(mode, schema):
            self.assertEqual(schema, SCHEMA)
            calls.append((mode, len(f.requests)))
            if mode != 'cancel':
                for key in ci.SELECTED:
                    f.sites[key].update(published=mode == 'show', updatedAt='browser')
        with patch.dict(os.environ, OS_GUARD), patch('builtins.print'):
            ci.exercise(f, ROOT, READER, f.sites['10'], f.sites['11'], browser=gesture)
        self.assertEqual(calls, [('cancel', 5), ('show', 5), ('hide', 7)])
        self.assertEqual([(r, flag) for r, flag, _, _ in f.requests[5:]], [(ci.READER, False), (None, False)])

    def test_failed_browser_evidence_does_not_replay_or_compensate(self):
        for fault, expected in [('cancel-write', ['cancel']), ('unknown', ['cancel', 'show']),
                                ('side-effect', ['cancel', 'show']), ('no-op', ['cancel', 'show'])]:
            with self.subTest(fault=fault):
                f = Native()
                seen = []
                def gesture(mode, schema):
                    seen.append(mode)
                    if fault == 'cancel-write':
                        f.sites[ci.DECOY]['updatedAt'] = 'cancel'
                    elif mode == 'show' and fault == 'unknown':
                        raise ValueError('Uncertain result')
                    elif mode == 'show' and fault == 'side-effect':
                        for key in ci.CODES:
                            f.sites[key]['published'] = True
                with self.assertRaises(ValueError), patch.dict(os.environ, OS_GUARD):
                    ci.exercise(f, ROOT, READER, f.sites['10'], f.sites['11'], browser=gesture)
                self.assertEqual(seen, expected)
                self.assertEqual(len(f.requests), 5)

    def test_malformed_or_rounded_ids_and_unsafe_requests_never_get_coerced(self):
        self.assertEqual(ci.identity(ci.SELECTED[0]), ci.SELECTED[0])
        for malformed in (int(ci.SELECTED[0]), '01', '１２', True, '9223372036854775808'):
            with self.assertRaises(ValueError):
                ci.identity(malformed)
        for combination in ((None, 'root', True), ('token', None, True), (ROOT, 'root', 1), (ROOT, 'admin', True)):
            with self.assertRaises(ValueError):
                ci.selected_request(*combination)


if __name__ == '__main__':
    unittest.main()
