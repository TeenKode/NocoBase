from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import gateway
import gateway_tls as tls


class GatewayTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        for name, san in (("old", "IP:127.0.0.1"),
                          ("new", "IP:127.0.0.1,DNS:school.example.test"),
                          ("no-san", None)):
            args = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "2", "-subj", "/CN=school.example.test",
                    "-keyout", str(cls.root / f"{name}.key"), "-out", str(cls.root / f"{name}.crt")]
            if san:
                args += ["-addext", f"subjectAltName={san}"]
            subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.configuration = self.directory / "gateway.conf"
        self.before = gateway.config("127.0.0.1", 18443, 13002, self.directory, Path("/run/test"), "127.0.0.1")
        self.configuration.write_text(self.before)
        for name in ("tls.crt", "tls.key"):
            (self.directory / name).write_bytes((self.root / name.replace("tls", "old")).read_bytes())
        self.certificate = self.root / "new.crt"
        self.key = self.root / "new.key"

    def replace(self, reload, host=None):
        return tls.replace_tls(self.directory, self.certificate, self.key, self.certificate, host, reload)

    def test_rejects_invalid_inputs_before_reload(self):
        reload = Mock()
        valid_key = self.key
        self.key = self.root / "old.key"
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.replace(reload)
        self.key = valid_key
        with self.assertRaisesRegex(ValueError, "name, validity"):
            self.replace(reload, "wrong.example.test")
        self.certificate, self.key = self.root / "no-san.crt", self.root / "no-san.key"
        with self.assertRaisesRegex(ValueError, "subject alternative name"):
            self.replace(reload, "school.example.test")
        reload.assert_not_called()
        self.assertEqual(self.configuration.read_text(), self.before)
        self.assertEqual(list(self.directory.glob("tls-*")), [])

    def test_activation_and_root_only_storage(self):
        command = tls.command
        with patch.object(tls, "command", side_effect=lambda *args, **kw: (
            b"" if args[0] == "nginx" else command(*args, **kw)
        )):
            with patch.object(tls, "wait_for_gateway") as probe:
                reload = Mock()
                self.assertEqual(self.replace(reload, "school.example.test"), "school.example.test:18443")
                reload.assert_called_once()
                self.assertEqual(probe.call_args.args[0], "school.example.test")
        _, host, _, current = tls.read_gateway(self.directory)
        self.assertEqual(host, "school.example.test")
        self.assertEqual(current.read_bytes(), self.certificate.read_bytes())
        self.assertEqual(current.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(current.with_name("tls.key").stat().st_mode & 0o777, 0o600)

    def test_old_and_new_gateway_configs_roundtrip(self):
        for tls_web, updates_web in ((False, False), (True, False), (False, True), (True, True)):
            rendered = gateway.config("127.0.0.1", 18443, 13002, self.directory,
                                      Path("/run/test"), "127.0.0.1", tls_web, updates_web)
            self.configuration.write_text(rendered)
            old, host, settings, cert = tls.read_gateway(self.directory)
            self.assertEqual(old, rendered)
            self.assertEqual(settings[5:], (tls_web, updates_web))
            self.assertEqual(gateway.config(host, *settings, certificate_directory=cert.parent), rendered)
        self.configuration.write_text(rendered.replace("proxy_read_timeout 40s;", "proxy_read_timeout 99s;", 1))
        with self.assertRaisesRegex(ValueError, "manually modified"):
            tls.read_gateway(self.directory)

    def test_log_route_preserved_during_tls_rotation(self):
        rendered = gateway.config("127.0.0.1", 18443, 13002, self.directory,
                                  Path("/run/test"), "127.0.0.1", True, True, True)
        self.configuration.write_text(rendered)
        command = tls.command
        with patch.object(tls, "command", side_effect=lambda *args, **kw: (
            b"" if args[0] == "nginx" else command(*args, **kw)
        )), patch.object(tls, "wait_for_gateway"):
            self.replace(Mock(), "school.example.test")
        actual, host, settings, cert = tls.read_gateway(self.directory)
        self.assertEqual(settings[5:], (True, True, True))
        self.assertIn("proxy_pass http://unix:/run/otkrytie-update-log.sock:;", actual)
        self.assertEqual(gateway.config(host, *settings, certificate_directory=cert.parent), actual)
        self.configuration.write_text(actual.replace("proxy_read_timeout 10s;", "proxy_read_timeout 90s;", 1))
        with self.assertRaisesRegex(ValueError, "manually modified"):
            tls.read_gateway(self.directory)

    def test_verify_route_roundtrip_and_tamper_refusal(self):
        for log_web in (False, True):
            with self.subTest(log_web=log_web):
                rendered = gateway.config("127.0.0.1", 18443, 13002, self.directory,
                                          Path("/run/test"), "127.0.0.1",
                                          True, True, log_web, True)
                self.configuration.write_text(rendered)
                actual, host, settings, cert = tls.read_gateway(self.directory)
                self.assertEqual(settings[5:], (True, True, log_web, True))
                self.assertEqual(gateway.config(host, *settings, certificate_directory=cert.parent), actual)
                self.configuration.write_text(actual.replace("770s;", "771s;", 1))
                with self.assertRaisesRegex(ValueError, "manually modified"):
                    tls.read_gateway(self.directory)

    def test_tls_replacement_retains_update_routes(self):
        rendered = gateway.config("127.0.0.1", 18443, 13002, self.directory,
                                  Path("/run/test"), "127.0.0.1", True, True)
        self.configuration.write_text(rendered)
        command = tls.command
        with patch.object(tls, "command", side_effect=lambda *args, **kw: (
            b"" if args[0] == "nginx" else command(*args, **kw)
        )), patch.object(tls, "wait_for_gateway"):
            self.replace(Mock(), "school.example.test")
        actual, host, settings, cert = tls.read_gateway(self.directory)
        self.assertEqual(host, "school.example.test")
        self.assertEqual(settings[5:], (True, True))
        self.assertEqual(actual.count("proxy_pass http://unix:/run/otkrytie-update-status.sock:;"), 5)
        self.assertIn("proxy_set_header X-Otkrytie-Origin https://school.example.test:18443;", actual)
        self.assertEqual(cert.read_bytes(), self.certificate.read_bytes())

    def test_probe_failure_restores_configuration(self):
        command = tls.command
        with patch.object(tls, "command", side_effect=lambda *args, **kw: (
            b"" if args[0] == "nginx" else command(*args, **kw)
        )):
            with patch.object(tls, "wait_for_gateway", side_effect=[None, ValueError("new health failed"), None]) as probe:
                configs = []
                with self.assertRaisesRegex(ValueError, "new health failed"):
                    self.replace(lambda: configs.append(self.configuration.read_text()))
                self.assertNotEqual(configs[0], self.before)
                self.assertEqual(configs[1], self.before)
                self.assertEqual(probe.call_count, 3)
        self.assertEqual(list(self.directory.glob("tls-*")), [])


if __name__ == "__main__":
    unittest.main()
