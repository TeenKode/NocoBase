import importlib.util
from pathlib import Path
import shlex
import subprocess
import unittest

spec = importlib.util.spec_from_file_location("network_install", Path(__file__).with_name("network-install-command.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class CommandTests(unittest.TestCase):
    def test_command_pins_launcher_and_bundle(self):
        command = mod.install_command("0.1.0", "a" * 64, "b" * 64)
        self.assertNotIn("\n", command)
        subprocess.run(["bash", "-n"], input=command + "\n", text=True, check=True)
        shell, option, script, label, url, digest, version, fingerprint = shlex.split(command)
        self.assertEqual((shell, option, label, version), ("bash", "-c", "otkrytie", "0.1.0"))
        self.assertEqual(url, "https://github.com/TeenKode/NocoBase/releases/download/v0.1.0/otkrytie-0.1.0-install.sh")
        self.assertEqual((digest, fingerprint), ("a" * 64, "b" * 64))
        self.assertLess(script.index("sha256sum"), script.index("--install --release"))
        self.assertIn('--proto-redir "=https"', script)

    def test_reject_unpinned_or_unsafe_input(self):
        for version, digest, key in (
            ("latest", "a" * 64, "b" * 64),
            ("0.0.9; unsafe", "a" * 64, "b" * 64),
            ("0.0.9", "a" * 63, "b" * 64),
            ("0.0.9", "a" * 64, "B" * 64),
        ):
            with self.assertRaises(ValueError):
                mod.install_command(version, digest, key)


if __name__ == "__main__":
    unittest.main()
