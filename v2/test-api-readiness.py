import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("readiness", Path(__file__).with_name("api-readiness.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class ReadinessTests(unittest.TestCase):
    def test_guest_closed(self):
        for status in (401, 403):
            with patch.object(mod, "request", return_value=(status, {"errors": [{}]})):
                mod.guest(None, "")
        for status, doc in ((200, {"data": []}), (404, {"errors": [{}]}), (401, {})):
            with patch.object(mod, "request", return_value=(status, doc)):
                with self.assertRaises(ValueError):
                    mod.guest(None, "")

    def test_retry_only_not_ready(self):
        with patch.object(mod, "guest", side_effect=[mod.NotReady(), mod.NotReady(), None]) as probe:
            with patch.object(mod.time, "sleep"):
                mod.wait_ready(None, "", 5)
            self.assertEqual(probe.call_count, 3)
        with patch.object(mod, "guest", side_effect=ValueError("guest exposed")) as probe:
            with self.assertRaises(ValueError):
                mod.wait_ready(None, "", 5)
            self.assertEqual(probe.call_count, 1)

    def test_login(self):
        with patch.object(mod, "request", side_effect=[(200, {"data": {"token": "synthetic"}}),
                                                       (200, {"data": []})]) as call:
            mod.verify_login(None, "", "School_admin", "пароль #123")
            self.assertEqual(call.call_args_list[0].args[3],
                             {"account": "School_admin", "password": "пароль #123"})
            self.assertEqual(call.call_args.kwargs["token"], "synthetic")
        with patch.object(mod, "request", return_value=(401, {"errors": [{}]})):
            with self.assertRaises(ValueError):
                mod.verify_login(None, "", "School_admin", "пароль #123")

    def test_endpoint(self):
        _, base = mod.client("127.0.0.1", 13002, None)
        self.assertEqual(base, "http://127.0.0.1:13002/api/")
        for host in ("example.com", "192.0.2.1", "127.0.0.1/path"):
            with self.assertRaises(ValueError):
                mod.client(host, 13002, None)

if __name__ == "__main__":
    unittest.main()
