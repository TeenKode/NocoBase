import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import period_migration_admission as admission

STATE = b'LoadState=loaded\nActiveState=inactive\nSubState=dead\n'


class AdmissionTests(unittest.TestCase):
    def fake(self, mode='correct'):
        def runner(args, **kwargs):
            self.assertEqual(kwargs['env'], admission.ENV)
            self.assertTrue(kwargs['capture_output'])
            if args[0] == '/usr/bin/systemctl':
                raw = STATE.replace(b'inactive', b'active') if mode == 'running' else STATE
            elif args[0] == '/usr/bin/ss':
                raw = b'LISTEN' if mode == 'listener' else b''
            else:
                self.assertEqual(args, admission.PSQL)
                raw = b'' if mode == 'false_success' else admission.SENTINEL
                if mode == 'verify_failure' and b'ACCESS SHARE MODE' in kwargs['input']:
                    return SimpleNamespace(returncode=1, stdout=b'', stderr=b'private error')
            return SimpleNamespace(returncode=0, stdout=raw)
        return Mock(side_effect=runner)

    def run_helper(self, runner, *, verify_only=False, uid=0):
        with patch.object(admission.os, 'geteuid', return_value=uid), patch.object(admission, 'validate_inventory') as validate:
            result = admission.execute(verify_only=verify_only, runner=runner)
            validate.assert_called_once_with(admission.HERE / 'school-model.py')
            return result

    def test_fixed_database_owner_guard_before_role_and_mutation(self):
        sql = admission.scoped_sql(verify_only=False)
        self.assertIn("current_database() <> 'otkrytie'", sql)
        self.assertIn('NOT BETWEEN 170000 AND 179999', sql)
        self.assertIn("r.rolname='otkrytie'", sql)
        self.assertIn("backend_type='client backend'", sql)
        self.assertLess(sql.index('$period_admission$;'), sql.index('SET LOCAL ROLE otkrytie;'))
        self.assertLess(sql.index('SET LOCAL ROLE otkrytie;'), sql.index('ALTER TABLE'))
        self.assertNotIn('ALTER TABLE', admission.scoped_sql(verify_only=True))

    def test_apply_then_independent_verification(self):
        runner = self.fake()
        self.assertTrue(self.run_helper(runner))
        self.assertEqual(runner.call_count, 6)
        payloads = [kw['input'] for _, kw in runner.call_args_list if kw['input'] is not None]
        self.assertIn(b'ALTER TABLE', payloads[0])
        self.assertNotIn(b'ALTER TABLE', payloads[1])
        self.assertIn(b'ACCESS SHARE MODE', payloads[1])

    def test_verify_only_never_applies(self):
        runner = self.fake()
        self.assertTrue(self.run_helper(runner, verify_only=True))
        self.assertEqual(runner.call_count, 3)
        self.assertNotIn(b'ALTER TABLE', runner.call_args.kwargs['input'])

    def test_refuse_running_service_or_listener_before_sql(self):
        for mode in ('running', 'listener'):
            runner = self.fake(mode)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.run_helper(runner)
            self.assertTrue(all(kw['input'] is None for _, kw in runner.call_args_list))

    def test_false_success_or_failed_postcheck_refused(self):
        for mode in ('false_success', 'verify_failure'):
            runner = self.fake(mode)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.run_helper(runner)

    def test_nonroot_or_invalid_mode_before_io(self):
        runner = self.fake()
        with patch.object(admission.os, 'geteuid', return_value=1000), self.assertRaises(ValueError):
            admission.execute(runner=runner)
        with patch.object(admission.os, 'geteuid', return_value=0), self.assertRaises(ValueError):
            admission.execute(verify_only=1, runner=runner)
        runner.assert_not_called()


    def test_fresh_install_applies_period_checks_before_gateway_exposure(self):
        installer = (admission.HERE / 'install-native-preview.sh').read_text()
        builder = (admission.HERE / 'build-preview-bundle.sh').read_text()
        model = installer.index('python3 "$here/v2/school-model.py" --host 127.0.0.1')
        stop = installer.index('systemctl stop otkrytie.service', model)
        apply = installer.index('from period_migration_admission import execute', stop)
        start = installer.index('systemctl start otkrytie.service', apply)
        ready = installer.index('python3 "$here/v2/api-readiness.py" --port 13000', start)
        gateway = installer.index('systemctl enable --now otkrytie-gateway.service', ready)
        self.assertLess(model, stop)
        self.assertLess(stop, apply)
        self.assertLess(apply, start)
        self.assertLess(start, ready)
        self.assertLess(ready, gateway)
        self.assertNotIn('school-model.py" --host "$public_ip"', installer)
        for name in ('domain_period_inventory.py', 'school_period_migration.py',
                     'period_migration_admission.py'):
            with self.subTest(name=name):
                self.assertIn(name, installer)
                self.assertIn(name, builder)

if __name__ == '__main__':
    unittest.main()
