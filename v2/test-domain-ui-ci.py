import unittest
import domain_ui_ci as ui


class NativeUITests(unittest.TestCase):
    def fixture(self, wrong=False, export='strict', leaked=False, invalid_request=False):
        calls = []
        def call(action, **kw):
            calls.append((action, kw))
            if action == 'flowSurfaces:applyBlueprint':
                self.assertEqual(kw['token'], 'root')
                self.assertEqual(kw['values']['mode'], 'create')
                return {'target': {'pageSchemaUid': 'synthetic'}}
            if action == 'flowSurfaces:get':
                self.assertEqual(kw['query'], {'pageSchemaUid': 'synthetic'})
                columns = [{'use': 'TableColumnModel', 'stepParams': {'fieldSettings': {'init': {'fieldPath': f}}}}
                           for f in (ui.FIELDS[:-1] if wrong else ui.FIELDS)]
                columns.append({'use': 'TableActionsColumnModel', 'subModels': {'actions': [
                    {'use': 'ViewActionModel'}, {'use': 'EditActionModel'}]}})
                return {'tree': {'subModels': {'grid': {'use': 'TableBlockModel', 'subModels': {
                    'columns': columns, 'actions': {'use': 'AddNewActionModel'}}}}}}
            if kw['token'] != 'root':
                self.assertEqual(kw['expected'], (401,403))
                if invalid_request:
                    raise AssertionError('status 400')
                return {'document': {}} if leaked else None
            if export != 'strict' and 'options' not in kw['values']:
                return None
            if export == 'refused':
                return None
            result = {'document': {'mode': 'replace', 'target': {'pageSchemaUid': 'synthetic'}, 'tabs': [{'blocks': [{
                'collection': ui.COLLECTION, 'type': 'table', 'fields': [{'field': f} for f in ui.FIELDS],
                'actions': ['addNew'], 'recordActions': [{'type': 'edit'}, 'view'],
            }]}]}}
            if export == 'warn':
                result['unsupported'] = [{'reasonCode': 'synthetic'}]
            return result
        return calls, call

    def test_native_authoring_roundtrip(self):
        calls, call = self.fixture()
        ui.exercise(call, 'root', 'reader')
        self.assertEqual(len(calls), 5)

    def test_incomplete_persisted_fields_rejected(self):
        calls, call = self.fixture(wrong=True)
        with self.assertRaises(AssertionError):
            ui.exercise(call, 'root', 'reader')
        self.assertEqual(len(calls), 2)

    def test_warning_export_keeps_gap(self):
        calls, call = self.fixture(export='warn')
        ui.exercise(call, 'root', 'reader')
        self.assertEqual(len(calls), 6)
        successful = calls[3][1]['values']
        self.assertEqual(successful['options'], {'unsupported': 'warn'})
        self.assertTrue(all(kw['values'] == successful for _, kw in calls[4:]))

    def test_refused_export_keeps_gap(self):
        calls, call = self.fixture(export='refused')
        with self.assertRaisesRegex(ValueError, 'ACL evidence unavailable'):
            ui.exercise(call, 'root', 'reader')
        self.assertEqual(len(calls), 4)

    def test_metadata_or_invalid_request_cannot_prove_denial(self):
        for options, error, message in [({'leaked': True}, ValueError, 'returned metadata'),
                                        ({'invalid_request': True}, AssertionError, 'status 400')]:
            with self.subTest(options=options), self.assertRaisesRegex(error, message):
                calls, call = self.fixture(export='warn', **options)
                ui.exercise(call, 'root', 'reader')

if __name__ == '__main__': unittest.main()
