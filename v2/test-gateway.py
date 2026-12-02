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

if __name__ == "__main__":
    unittest.main()
