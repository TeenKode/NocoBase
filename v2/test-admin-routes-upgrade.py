"""Native unit-level gateway transition regressions; no actual services modified."""
from contextlib import ExitStack
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import gateway

spec = importlib.util.spec_from_file_location("updater", Path(__file__).with_name("update-v2.py"))
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class AdminTransitionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.etc = root / "etc"
        self.units = root / "units"
        self.bundle = root / "bundle"
        self.stage = root / "backup"
        for p in (self.etc, self.units, self.bundle / "deploy", self.stage):
            p.mkdir(parents=True)
        self.config = self.etc / "gateway.conf"
        (self.etc / "tls.crt").write_bytes(b"certificate")
        for group in updater.ADMIN_UNITS:
            for name in group:
                content = name.encode()
                (self.bundle / "deploy" / name).write_bytes(content)
                if group == updater.TLS_UNITS:
                    (self.units / name).write_bytes(content)
        self.before = gateway.config("127.0.0.1", 443, 13000, self.etc,
                                     Path("/run/test"), "127.0.0.1", True)
        self.config.write_text(self.before)
        self.stack.enter_context(patch.object(updater, "ETC", self.etc))
        self.stack.enter_context(patch.object(updater, "UNITS", self.units))
        self.stack.enter_context(patch.object(updater, "protected", side_effect=lambda p: p))
        self.stack.enter_context(patch.object(updater, "leaf_der", return_value=b"pinned"))
        self.run = self.stack.enter_context(patch.object(updater, "run"))
        self.reload = self.stack.enter_context(patch.object(updater, "reload_service"))
        self.probe = self.stack.enter_context(patch.object(updater, "wait_for_gateway"))

    def test_upgrade_and_rollback_preserve_tls(self):
        plan = updater.prepare_admin_routes(self.bundle, self.stage)
        self.assertEqual(plan["old_flags"], (True, False, False))
        self.assertEqual(self.config.read_text(), self.before)
        updater.quiesce_admin_routes(plan)
        self.assertEqual(self.run.call_args_list[-2].args, ("systemctl", "stop", "otkrytie-tls.socket"))
        self.assertEqual(self.run.call_args_list[-1].args, ("systemctl", "stop", "otkrytie-tls.service"))
        updater.activate_admin_routes(plan)
        self.assertIn("/_otkrytie/updates", self.config.read_text())
        self.assertEqual(self.probe.call_count, 3)
        self.assertEqual(self.probe.call_args.kwargs["path"], "/_otkrytie/updates/log")
        self.assertEqual(self.probe.call_args.kwargs["expected_status"], 405)
        self.assertTrue((self.units / updater.LOG_UNITS[1]).exists())
        self.assertTrue((self.units / updater.STATUS_UNITS[0]).exists())
        updater.restore_admin_routes(plan)
        self.assertEqual(self.config.read_text(), self.before)
        self.assertEqual(sorted(p.name for p in self.units.iterdir()), sorted(updater.TLS_UNITS))
        self.assertEqual(self.probe.call_args.kwargs["path"], "/_otkrytie/tls")
        self.assertEqual((self.etc / "tls.crt").read_bytes(), b"certificate")

    def test_existing_log_route_roundtrip_without_recreating_units(self):
        self.before = gateway.config("127.0.0.1", 443, 13000, self.etc,
                                     Path("/run/test"), "127.0.0.1", True, True, True)
        self.config.write_text(self.before)
        for group in updater.ADMIN_UNITS:
            for name in group:
                (self.units / name).write_bytes((self.bundle / "deploy" / name).read_bytes())
        plan = updater.prepare_admin_routes(self.bundle, self.stage)
        self.assertEqual(plan["old_flags"], (True, True, True))
        self.assertEqual(plan["new_groups"], ())
        updater.quiesce_admin_routes(plan)
        updater.activate_admin_routes(plan, maintenance=True)
        self.assertIn("location = /_otkrytie/updates/log {", self.config.read_text())
        self.assertIn("return 503", self.config.read_text())
        updater.restore_admin_routes(plan)
        self.assertEqual(self.config.read_text(), self.before)
        self.assertEqual(sorted(p.name for p in self.units.iterdir()),
                         sorted(name for group in updater.ADMIN_UNITS for name in group))
        self.assertFalse(plan["created_units"])

    def test_foreign_log_unit_refused_before_changes(self):
        (self.units / updater.LOG_UNITS[1]).write_text("external")
        with self.assertRaisesRegex(ValueError, "unit"):
            updater.prepare_admin_routes(self.bundle, self.stage)
        self.assertEqual(self.config.read_text(), self.before)
        self.reload.assert_not_called()

    def test_existing_modified_unit_rejected_before_mutation(self):
        (self.units / updater.TLS_UNITS[0]).write_text("custom")
        with self.assertRaisesRegex(ValueError, "unit"):
            updater.prepare_admin_routes(self.bundle, self.stage)
        self.assertEqual(self.config.read_text(), self.before)
        self.reload.assert_not_called()
        self.assertFalse(any(c.args[:2] == ("systemctl", "stop") for c in self.run.call_args_list))

    def test_external_unit_created_during_transition_is_not_deleted(self):
        plan = updater.prepare_admin_routes(self.bundle, self.stage)
        updater.quiesce_admin_routes(plan)
        outsider = self.units / updater.STATUS_UNITS[1]
        outsider.write_text("external socket")
        with self.assertRaisesRegex(ValueError, "unit"):
            updater.activate_admin_routes(plan)
        updater.restore_admin_routes(plan)
        self.assertEqual(outsider.read_text(), "external socket")
        self.assertFalse((self.units / updater.STATUS_UNITS[0]).exists())
        self.assertFalse(any(c.args[:3] == ("systemctl", "disable", "--now")
                             for c in self.run.call_args_list))
        self.assertEqual(self.config.read_text(), self.before)

    def test_partial_activation_can_rollback(self):
        plan = updater.prepare_admin_routes(self.bundle, self.stage)
        updater.quiesce_admin_routes(plan)
        self.probe.side_effect = ValueError("probe failed")
        with self.assertRaises(ValueError):
            updater.activate_admin_routes(plan)
        self.probe.side_effect = None
        updater.restore_admin_routes(plan)
        self.assertEqual(self.config.read_text(), self.before)
        self.assertEqual(sorted(p.name for p in self.units.iterdir()), sorted(updater.TLS_UNITS))


if __name__ == "__main__":
    unittest.main()
