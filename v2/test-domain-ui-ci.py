import unittest
import domain_ui_ci as ui


class NativeUITests(unittest.TestCase):
    def fixture(self, wrong=False, export='strict'):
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
                return None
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

    def test_refused_export_keeps_gap(self):
        calls, call = self.fixture(export='refused')
        ui.exercise(call, 'root', 'reader')
        self.assertEqual(len(calls), 6)

if __name__ == '__main__': unittest.main()
