"""No-network guards for the native synthetic import rehearsal."""
from copy import deepcopy
from email.message import Message
from email.parser import BytesParser
from email.policy import default
from pathlib import Path
from xml.sax.saxutils import escape
import io
import json
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

sys.dont_write_bytecode = True
from period_model_reapply_ci import load_module
import form_kind_import_ci as fixture
import form_kind_prepare_ci as prepared
import pre_workbook_ci as workbook


SHAPES = load_module('import_fixture_xlsx_shape', 'test-pre-workbook-ci.py').WorkbookChecks()
SCHOOL = load_module('import_fixture_school_model', 'school-model.py')


def wire(value):
    return json.dumps(value).encode()


def headers(extra=None):
    result = Message()
    result['Content-Type'] = 'application/json'
    for name, value in (extra or {}).items():
        result[name] = value
    return result


def package(table, *, special=None):
    def row(index, values):
        attrs = ' s="1" customFormat="1"' if index == 1 else ''
        cells = ''.join(
            special if special and (index, col) == (2, 1) else f'<c r="{chr(64+col)}{index}" t="str"><v>{escape(value)}</v></c>'
            for col, value in enumerate(values, 1)
        )
        return f'<row r="{index}" spans="1:{len(values)}" x14ac:dyDescent="0.25"{attrs}>{cells}</row>'
    return SHAPES.package(data_rows=''.join(row(index, values) for index, values in enumerate(table, 1)))


def duplicate(code):
    return {'errors': [{'message': 'Unique constraint error, fields: ' + json.dumps({'code': code})}]}


class Guards(unittest.TestCase):
    def test_exact_two_parts_and_actual_closed_workbook_cases(self):
        for case, matrix in fixture.CASES.items():
            blob = package(matrix)
            payload = fixture.multipart(blob, case)
            parsed = BytesParser(policy=default).parsebytes(
                b'Content-Type: multipart/form-data; boundary=' + fixture.BOUNDARY + b'\r\n\r\n' + payload)
            columns, file = list(parsed.iter_parts())
            self.assertEqual(columns.get_param('name', header='Content-Disposition'), 'columns')
            self.assertEqual(json.loads(columns.get_payload()), [
                {'dataIndex': [name], 'title': label} for name, label in zip(fixture.FIELDS, fixture.HEADERS, strict=True)
            ])
            self.assertEqual(file.get_param('name', header='Content-Disposition'), 'file')
            self.assertEqual(file.get_filename(), 'ci-form-kinds.xlsx')
            self.assertEqual(file.get_payload(decode=True), blob)
        good = fixture.CASES['good']
        extra = [(*row, 'Unexpected') for row in good]
        formula = '<c r="A2"><f>1+1</f><v>2</v></c>'
        for invalid in (package(extra), package(good, special=formula), package(fixture.CASES['header']), b'bad'):
            with self.assertRaises(ValueError):
                fixture.multipart(invalid, 'good')

    def test_native_duplicate_is_not_accepted_on_generic_error_or_wrong_field(self):
        code = fixture.BASE[0]
        fixture.check_reply(500, headers(), wire(duplicate(code)), 'duplicate', duplicate=(code,))
        for status, reply in (
            (400, duplicate(code)), (500, duplicate('not-the-conflicting-code')),
            (500, {'errors': [{'message': 'Unexpected implementation error'}]}),
            (500, {'errors': [{'message': 'Unique constraint error, fields: {"id":"1"}'}]}),
            (500, {**duplicate(code), 'meta': {'successCount': 0}}),
        ):
            with self.assertRaises(ValueError):
                fixture.check_reply(status, headers(), wire(reply), 'duplicate', duplicate=(code,))

    def test_success_and_header_field_permission_categories_are_closed(self):
        success = {'data': {'successCount': 2}, 'meta': {'successCount': 2}}
        badhead = {'errors': [{'message': 'Headers not found. Expected headers: Код, Название'}]}
        badfield = {'errors': [{'message': 'Field not found: ' + fixture.UNKNOWN_FIELD}]}
        denied = {'errors': [{'message': 'Forbidden'}]}
        for status, reply, outcome in ((200, success, 'success'), (400, badhead, 'headers'),
                                       (400, badfield, 'field'), (403, denied, 'denied'), (401, denied, 'denied')):
            fixture.check_reply(status, headers(), wire(reply), outcome)
        for status, reply, outcome in (
            (200, {'data': {'successCount': 2}}, 'success'), (200, {**success, 'meta': {'successCount': 1}}, 'success'),
            (200, {**success, 'meta': {'successCount': '2'}}, 'success'), (201, success, 'success'),
            (500, badhead, 'headers'), (400, badfield, 'headers'), (400, denied, 'denied'),
            (403, {**denied, 'data': []}, 'denied'),
            (403, {'errors': [{'message': fixture.NEW[0][0]}]}, 'denied'),
        ):
            with self.assertRaises(ValueError):
                fixture.check_reply(status, headers(), wire(reply), outcome)
        for extra in ({'Content-Disposition': 'attachment'}, {'X-New-Token': 'fixture-only'},
                      {'X-Other': 'private-test-sentinel'}, {'Location': '/unexpected'}):
            with self.assertRaises(ValueError):
                fixture.check_reply(403, headers(extra), wire(denied), 'denied', tokens=('private-test-sentinel',))

    def test_native_bigint_ids_and_bounded_full_row_comparison(self):
        a, b = fixture.NEW
        rows = [{'id': '9007199254740992', 'code': a[0], 'title': a[1]},
                {'id': 9007199254740993, 'code': b[0], 'title': b[1]}]
        self.assertEqual([fixture.key(row) for row in fixture.dictionary_rows(rows, fixture.NEW).values()],
                         ['9007199254740992', '9007199254740993'])
        for invalid in ([rows[0], {**rows[1], 'id': rows[0]['id']}],
                        [{**rows[0], 'code': int(a[0])}, rows[1]],
                        [{**rows[0], 'id': 9.007199254740992e+15}, rows[1]],
                        [*rows, {'id': '1', 'code': 'extra-code', 'title': 'extra title'}]):
            with self.assertRaises(ValueError):
                fixture.dictionary_rows(invalid, fixture.NEW)
        self.assertTrue(fixture.STATE.startswith('BEGIN READ ONLY;'))
        self.assertIn('FROM ONLY public."schoolEducationFormKinds"', fixture.STATE)
        self.assertIn('i.indnatts = 1 AND i.indkey[0] = a.attnum', fixture.PROVEN_SCHEMA)

    def test_distinct_cwd_import_tmp_and_configured_export_tmp_are_required(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            app, storage = root / 'app', root / 'storage'
            for path in (app, storage, storage / 'tmp'):
                path.mkdir(mode=0o700)
            layout = fixture.prepare_tmp(app, storage)
            self.assertEqual(layout[1], (app / 'storage' / 'tmp', storage / 'tmp'))
            fixture.empty_tmp(layout)
            for out in layout[1]:
                leftover = out / 'fixture-private-marker.xlsx'
                leftover.write_bytes(b'literal-synthetic')
                with self.assertRaises(ValueError):
                    fixture.empty_tmp(layout)
                leftover.unlink()
            stored, _ = layout
            path = layout[1][0]
            path.rename(path.with_name('original-tmp'))
            path.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                fixture.empty_tmp(layout)
            self.assertIn(path, stored)

    def test_alias_import_temp_symlink_is_refused_without_touching_target(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            app, storage = root / 'app', root / 'storage'
            for path in (app, storage, storage / 'tmp'):
                path.mkdir(mode=0o700)
            (app / 'storage').symlink_to(storage, target_is_directory=True)
            with self.assertRaises(ValueError):
                fixture.prepare_tmp(app, storage)
            self.assertEqual(list((storage / 'tmp').iterdir()), [])

    def test_only_fixed_loopback_multipart_post_uses_the_existing_opener(self):
        denied = wire({'errors': [{'message': 'Forbidden'}]})
        reply = MagicMock()
        reply.status, reply.headers = 403, headers()
        reply.read.return_value = denied
        reply.__enter__.return_value = reply
        client = Mock(base=fixture.ENDPOINT)
        client.opener.open.return_value = reply
        body = fixture.multipart(package(fixture.CASES['good']), 'good')
        result = fixture.upload(client, body, {'token': 'in-memory-fixture-token', 'role': fixture.VIEW_ROLE})
        self.assertEqual(result, (403, reply.headers, denied))
        request, = client.opener.open.call_args.args
        self.assertEqual(request.full_url, fixture.ENDPOINT + fixture.ROUTE)
        self.assertEqual(request.get_method(), 'POST')
        self.assertEqual(request.data, body)
        self.assertIn('Xlsx', request.full_url)
        wrong = Mock(base='https://example.test')
        with self.assertRaises(ValueError):
            fixture.upload(wrong, body, {})
        wrong.opener.open.assert_not_called()


class Scenario:
    def __init__(self, partial=False):
        self.applied, self.partial, self.rows = False, partial, []
        self.views = [{'scenario': value} for value in workbook.LABELS]
        self.baseline = {'id': '9007199254740992', **dict(zip(fixture.FIELDS, fixture.BASE, strict=True)), 'createdAt': 'unchanged'}
        self.logs = []
        self.arrivals = {}
        self.blobs = {case: package(matrix) for case, matrix in fixture.CASES.items()}
        self.bodies = {case: fixture.multipart(blob, case) for case, blob in self.blobs.items()}
        self.wrong_field = fixture.multipart(self.blobs['good'], 'good', unknown=True)

    def query(self, sql):
        if sql == fixture.PROVEN_SCHEMA:
            return b't'
        if sql == fixture.STATE:
            return wire(self.rows)
        if 'to_regclass' in sql:
            return b't' if not self.applied else b'f'
        raise AssertionError('unexpected test probe')

    def login(self, account, password, role):
        if role != 'root':
            raise AssertionError('fixture requires the existing root')
        return {'role': role, 'token': 'test-root-control'}

    def api(self, action, **request):
        if action == 'roles:check':
            return {'role': fixture.VIEW_ROLE, 'allowAll': False, 'allowConfigure': False}
        if action == workbook.COLLECTION + ':list':
            return deepcopy(self.views)
        if action == 'collections:apply':
            [canonical] = [SCHOOL.collection(*row) for row in SCHOOL.REGISTRIES if row[0] == fixture.COLLECTION]
            if request['values'] != canonical or self.applied:
                raise AssertionError('not the single canonical fixture model')
            self.applied = True
            return {'verify': {'valid': True, 'issues': [], 'data': {
                **canonical, 'fields': [{'name': 'id', 'type': 'snowflakeId'},
                                         *({**field, 'type': 'string'} for field in canonical['fields'])]
            }}}
        if action == fixture.COLLECTION + ':create' and self.applied and not self.rows:
            self.rows.append(self.baseline.copy())
            return deepcopy(self.rows[0])
        if action == fixture.COLLECTION + ':get':
            return next(deepcopy(row) for row in self.rows if row['id'] == request['query']['filterByTk'])
        raise AssertionError('unexpected fixture API action')

    def upload(self, client, body, principal):
        case = 'good' if body == self.wrong_field else next(name for name, payload in self.bodies.items() if body == payload)
        self.logs.append((case, principal.get('role')))
        if principal.get('role') != 'root':
            self.arrivals[principal.get('role')] = body
            return 403, headers(), wire({'errors': [{'message': 'Forbidden'}]})
        if case == 'header':
            return 400, headers(), wire({'errors': [{'message': 'Headers not found. Expected headers: Код, Название'}]})
        if body == self.wrong_field:
            return 400, headers(), wire({'errors': [{'message': 'Field not found: ' + fixture.UNKNOWN_FIELD}]})
        if case == 'collision':
            if self.partial:
                self.rows.append({'id': '9007199254740999', **dict(zip(fixture.FIELDS, fixture.COLLISION[0], strict=True))})
            return 500, headers(), wire(duplicate(fixture.BASE[0]))
        if len(self.rows) > 1:
            return 500, headers(), wire(duplicate(fixture.NEW[0][0]))
        if not all(self.arrivals.get(role) == body for role in (None, fixture.VIEW_ROLE)):
            raise AssertionError('successful native case must use the exact denied requests')
        self.rows.extend({'id': f'900719925474099{idx}', **dict(zip(fixture.FIELDS, row, strict=True))}
                         for idx, row in enumerate(fixture.NEW, 3))
        return 200, headers(), wire({'data': {'successCount': 2}, 'meta': {'successCount': 2}})


class Paths(unittest.TestCase):
    def rehearse(self, case):
        with patch.object(fixture, 'empty_tmp'), patch.object(fixture, 'upload', side_effect=case.upload), patch.object(
                fixture, 'make_workbook', side_effect=lambda mode, *_: case.blobs[mode]):
            fixture.exercise(case, ('synthetic', 'not-used'), {'role': fixture.VIEW_ROLE, 'token': 'test-view-control'},
                             'not-used', None, {}, None, case.query, SCHOOL)

    def test_stock_order_preserves_baseline_and_failure_attempts(self):
        case = Scenario()
        with patch('sys.stdout', new_callable=io.StringIO) as stdout:
            self.rehearse(case)
        self.assertEqual(case.logs, [('good', None), ('good', fixture.VIEW_ROLE), ('header', 'root'),
                                    ('good', 'root'), ('good', 'root'), ('good', 'root'), ('collision', 'root')])
        self.assertEqual(len(stdout.getvalue().splitlines()), 1)
        self.assertEqual(case.rows[0], case.baseline)
        self.assertEqual(len(case.rows), 3)

    def test_any_partially_inserted_row_refuses_the_claim(self):
        case = Scenario(partial=True)
        with patch('sys.stdout', new_callable=io.StringIO) as out, self.assertRaisesRegex(ValueError, 'changed dictionary rows'):
            self.rehearse(case)
        self.assertEqual(out.getvalue(), '')


class PreparedBytePaths(unittest.TestCase):
    def case(self, *, drift=None):
        prior = [{'id': '9007199254778000', **dict(zip(fixture.FIELDS, fixture.BASE, strict=True)), 'audit': False}]
        after = prior[:] + [{'id': str(9007199254778001 + n), **dict(zip(fixture.FIELDS, pair, strict=True))}
                            for n, pair in enumerate(prepared.NEW)]
        if drift == 'prior':
            after[0] = dict(after[0], title='changed')
        if drift == 'partial':
            after.pop()
        api = Mock(base=fixture.ENDPOINT)
        root = {'role': 'root', 'token': 'synthetic-only-root'}

        def readback(resource, *, query, **_):
            self.assertEqual(resource, fixture.COLLECTION + ':get')
            found = dict(next(row for row in after if row['id'] == query['filterByTk']))
            if drift == 'numeric identity':
                found['id'] = int(found['id'])
            return found
        api.api.side_effect = readback
        expected = (200, headers(), wire({'data': {'successCount': 2}, 'meta': {'successCount': 2}}))
        byte_body = b'vetted-package-test-sentinel'
        proof = byte_body, {fixture.BASE[0]: prior[0]}, (fixture.BASE,)
        with patch.object(prepared, 'one_package', return_value=proof), patch.object(fixture, 'empty_tmp'), patch.object(
                fixture, 'upload', return_value=expected) as uploaded, patch('sys.stdout', new_callable=io.StringIO):
            if drift is None:
                prepared.exercise(api, root, prior, 'unused', None, {}, None, lambda _: wire(after))
                self.assertEqual(api.api.call_count, 2)
            else:
                with self.assertRaises(ValueError):
                    prepared.exercise(api, root, prior, 'unused', None, {}, None, lambda _: wire(after))
            uploaded.assert_called_once_with(api, byte_body, root)

    def test_prepared_bytes_are_uploaded_exactly_once_and_read_back(self):
        self.case()

    def test_prepared_readback_rejects_prior_drift_partial_or_unsafe_number(self):
        for drift in ('prior', 'partial', 'numeric identity'):
            with self.subTest(drift=drift):
                self.case(drift=drift)

    def test_refused_preparation_cannot_reach_the_application(self):
        api = Mock(base=fixture.ENDPOINT)
        role = {'role': 'root', 'token': 'synthetic-only-root'}
        with patch.object(prepared, 'one_package', side_effect=ValueError('fixed-fixture-refusal')), patch.object(
                fixture, 'upload') as uploaded:
            with self.assertRaisesRegex(ValueError, 'fixed-fixture-refusal'):
                prepared.exercise(api, role, [], 'unused', None, {}, None, Mock())
            uploaded.assert_not_called()
        api.api.assert_not_called()


if __name__ == '__main__':
    unittest.main()
