import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import period_model_reapply_ci as reapply


class ReapplyTests(unittest.TestCase):
    def test_native_apply_checks_every_response(self):
        model = SimpleNamespace(REGISTRIES=[('schoolA',), ('schoolB',)],
                                collection=lambda name: {'name': name}, verify_collection=Mock())
        api = Mock()
        reapply.apply_collections(model, api)
        self.assertEqual(api.call.call_count, 2)
        self.assertEqual(model.verify_collection.call_count, 2)
        model.verify_collection.side_effect = ValueError('bad proof')
        api.reset_mock()
        with self.assertRaisesRegex(ValueError, 'bad proof'):
            reapply.apply_collections(model, api)
        self.assertEqual(api.call.call_count, 1)

    def test_inventory_refuses_invalid_names(self):
        for names in ([], [('schoolA',), ('schoolA',)], [('schoolA; DROP',)]):
            model = SimpleNamespace(REGISTRIES=names)
            with self.subTest(names=names), self.assertRaises(ValueError):
                reapply.registry_names(model)
        pg = Mock()
        with self.assertRaises(ValueError):
            reapply.snapshot(pg, ('schoolA; DROP',))
        pg.assert_not_called()

    def test_reapply_postconditions(self):
        for mode in ('ok', 'catalog', 'data', 'rejected_data', 'no_catalog'):
            with self.subTest(mode=mode):
                state = {'catalog': b'' if mode == 'no_catalog' else b'oid|CHECK', 'rows': b'rows'}
                def pg(sql, *, expected=None):
                    if sql == 'catalog': return state['catalog']
                    if sql.startswith('SELECT count(*)'): return state['rows']
                    self.assertEqual((sql, expected), ('bad', ('23514', 'ck_school_period')))
                    if mode == 'rejected_data': state['rows'] = b'mutated'
                def apply():
                    if mode == 'catalog': state['catalog'] = b'other'
                    if mode == 'data': state['rows'] = b'other'
                call = lambda: reapply.verify_reapply(pg, apply, names=('schoolA',), catalog_query='catalog', bad_update='bad')
                if mode == 'ok': call()
                else:
                    with self.assertRaises(ValueError): call()

    def test_profile_refuses_excluded_or_missing_plugin(self):
        profile = SimpleNamespace(load_profile=lambda: ('2.2.53', ['required'], ['excluded']),
                                  plan=lambda inventory, required, excluded: ([n for n in required if not inventory.get(n)], [n for n in excluded if inventory.get(n)]))
        reapply.check_profile(lambda _: b'required|t\nexcluded|f', profile)
        for raw in (b'required|f', b'required|t\nexcluded|t', b'required|t\nrequired|t', b'required|true'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reapply.check_profile(lambda _: raw, profile)

    def test_server_command_fixed_loopback_and_sandbox(self):
        args = reapply.server_command(Path('/opt/otkrytie-v2-ci.test/period-lifecycle'))
        for value in ('--unit=' + reapply.UNIT, '--property=IPAddressDeny=any', '--property=IPAddressAllow=localhost', 'APP_PORT=13002', 'APP_HOST=127.0.0.1', '--property=ProtectSystem=strict', '--property=KillMode=control-group'):
            self.assertIn(value, args)
        self.assertNotIn('APP_PORT=13000', args)


if __name__ == '__main__':
    unittest.main()
