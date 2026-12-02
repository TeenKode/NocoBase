from pathlib import Path
import tempfile
import unittest
import gateway
import maintenance_gateway as maintenance


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.host = "school.example.test"
        self.settings = (443, 13000, Path("/etc/otkrytie"),
                         Path("/run/otkrytie-gateway"), "0.0.0.0", True, True)
        self.cert = Path("/etc/otkrytie/tls-custom")
        self.normal = gateway.config(self.host, *self.settings,
                                     certificate_directory=self.cert)

    def test_application_blocked_admin_preserved(self):
        blocked = maintenance.render(self.host, self.settings, self.cert, self.normal)
        self.assertIn('return 503 "Otkrytie maintenance.', blocked)
        self.assertNotIn("proxy_pass http://127.0.0.1:", blocked)
        self.assertNotIn("proxy_set_header Upgrade", blocked)
        self.assertIn("add_header Retry-After 60 always;", blocked)
        self.assertIn("ssl_certificate /etc/otkrytie/tls-custom/tls.crt;", blocked)
        self.assertEqual(blocked.split("        location / {")[0],
                         self.normal.split("        location / {")[0])
        self.assertEqual(blocked.count("proxy_pass http://unix:/run/otkrytie-update-status.sock:;"), 5)

    def test_log_route_remains_in_maintenance(self):
        settings = self.settings + (True,)
        normal = gateway.config(self.host, *settings, certificate_directory=self.cert)
        blocked = maintenance.render(self.host, settings, self.cert, normal)
        self.assertIn("location = /_otkrytie/updates/log {", blocked)
        self.assertIn("proxy_pass http://unix:/run/otkrytie-update-log.sock:;", blocked)
        self.assertNotIn("proxy_pass http://127.0.0.1:", blocked)

    def test_old_gateway(self):
        settings = self.settings[:5] + (False, False)
        normal = gateway.config(self.host, *settings, certificate_directory=self.cert)
        blocked = maintenance.render(self.host, settings, self.cert, normal)
        self.assertIn("return 503", blocked)
        self.assertNotIn("proxy_pass", blocked)

    def test_unknown_configuration_rejected(self):
        blocked = maintenance.render(self.host, self.settings, self.cert, self.normal)
        for unexpected in (blocked, self.normal.replace("13000;", "13002;"),
                           self.normal + "# manual edit\n"):
            with self.assertRaises(ValueError):
                maintenance.render(self.host, self.settings, self.cert, unexpected)

    def test_durable_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gateway.conf"
            path.write_bytes(b"normal")
            maintenance.durable_replace(path, b"blocked")
            self.assertEqual(path.read_bytes(), b"blocked")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
