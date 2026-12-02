import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("gateway", Path(__file__).with_name("gateway.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class GatewayTests(unittest.TestCase):
    def test_authority(self):
        self.assertEqual(mod.authority("192.0.2.1", 443), ("192.0.2.1", "IP:192.0.2.1"))
        self.assertEqual(mod.authority("school.example.test", 8443), ("school.example.test:8443", "DNS:school.example.test"))
        for host, port in [("bad;host", 443), ("x\n", 443), ("x/abc", 443), ("x", 13000), ("x", 0)]:
            with self.assertRaises(ValueError):
                mod.authority(host, port)

    def test_proxy(self):
        c = mod.config("127.0.0.1", 8443, 13002, Path("/etc/test"), Path("/run/test"), "127.0.0.1")
        for value in ("listen 127.0.0.1:8443 ssl;", "proxy_pass http://127.0.0.1:13002;",
                      "proxy_set_header X-Forwarded-Proto https;", "proxy_set_header Upgrade $http_upgrade;",
                      "proxy_set_header X-Forwarded-For $remote_addr;", "access_log off;", "TLSv1.2 TLSv1.3"):
            self.assertIn(value, c)
        self.assertNotIn("/main/", c)
        with self.assertRaises(ValueError):
            mod.config("localhost", 8443, 13002, Path("/etc/bad;path"), Path("/run/test"), "127.0.0.1")

    def test_independent_log_route_is_opt_in(self):
        args = ("127.0.0.1", 8443, 13000, Path("/etc/test"), Path("/run/test"), "127.0.0.1")
        self.assertNotIn("location = /_otkrytie/updates/log {", mod.config(*args, updates_web=True))
        rendered = mod.config(*args, updates_web=True, log_web=True)
        self.assertEqual(rendered.count("location = /_otkrytie/updates/log {"), 1)
        self.assertEqual(rendered.count("proxy_pass http://unix:/run/otkrytie-update-log.sock:;"), 1)
        with self.assertRaises(ValueError):
            mod.config(*args, log_web=True)

    def test_verification_route_is_opt_in_and_blocked_during_maintenance(self):
        args = ("127.0.0.1", 8443, 13000, Path("/etc/test"), Path("/run/test"), "127.0.0.1")
        self.assertNotIn("/_otkrytie/updates/verify", mod.config(*args, updates_web=True))
        with self.assertRaises(ValueError):
            mod.config(*args, verify_web=True)
        settings = (*args[1:], False, True, True, True)
        normal = mod.config(args[0], *settings)
        self.assertEqual(normal.count("location = /_otkrytie/updates/verify {"), 1)
        self.assertIn("proxy_read_timeout 770s;", normal)
        self.assertIn("proxy_pass http://unix:/run/otkrytie-update-verify.sock:;", normal)
        blocked = mod.render_maintenance(args[0], settings, Path("/etc/test"), normal)
        self.assertEqual(blocked.count("location = /_otkrytie/updates/verify {"), 1)
        self.assertNotIn("otkrytie-update-verify.sock", blocked)
        self.assertNotIn("proxy_pass http://127.0.0.1:", blocked)
        self.assertIn("otkrytie-update-log.sock", blocked)
        with self.assertRaises(ValueError):
            mod.render_maintenance(args[0], settings, Path("/etc/test"), normal.replace("770s", "771s"))

    def test_exact_update_routes_opt_in(self):
        args = ("school.example.test", 8443, 13000, Path("/etc/test"),
                Path("/run/test"), "127.0.0.1")
        original = mod.config(*args, tls_web=True)
        self.assertNotIn("/_otkrytie/updates", original)
        enabled = mod.config(*args, tls_web=True, updates_web=True)
        for suffix in ("", "/client.js", "/style.css", "/status", "/releases"):
            self.assertEqual(enabled.count("location = /_otkrytie/updates" + suffix + " {"), 1)
        self.assertEqual(enabled.count("proxy_pass http://unix:/run/otkrytie-update-status.sock:;"), 5)
        self.assertEqual(enabled.count("proxy_set_header X-Otkrytie-Origin https://school.example.test:8443;"), 6)
        self.assertIn("location = /_otkrytie/tls {", enabled)
        self.assertNotIn("location /_otkrytie/updates", enabled)
        self.assertIn("client_max_body_size 1k;", enabled)

if __name__ == "__main__":
    unittest.main()
