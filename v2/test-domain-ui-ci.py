import unittest
import domain_ui_ci as ui


class NativeUITests(unittest.TestCase):
    def fixture(self, wrong=False):
        calls = []
        def call(action, **kw):
            calls.append((action, kw))
            if action == 'flowSurfaces:applyBlueprint':
                self.assertEqual(kw['token'], 'root')
                self.assertEqual(kw['values']['mode'], 'create')
                return {'target': {'pageSchemaUid': 'synthetic'}}
            if kw['token'] != 'root':
                self.assertEqual(kw['expected'], (401,403))
                return None
            return {'document': {'mode': 'replace', 'target': {'pageSchemaUid': 'synthetic'}, 'tabs': [{'blocks': [{
                'collection': ui.COLLECTION, 'type': 'table',
                'fields': ui.FIELDS[:-1] if wrong else [{'field': f} for f in ui.FIELDS],
                'actions': ['addNew'], 'recordActions': [{'type': 'edit'}, 'view'],
            }]}]}}
        return calls, call

    def test_native_authoring_roundtrip(self):
        calls, call = self.fixture()
        ui.exercise(call, 'root', 'reader')
        self.assertEqual(len(calls), 4)

    def test_incomplete_fields_rejected(self):
        calls, call = self.fixture(wrong=True)
        with self.assertRaises(AssertionError):
            ui.exercise(call, 'root', 'reader')
        self.assertEqual(len(calls), 2)

if __name__ == '__main__': unittest.main()
