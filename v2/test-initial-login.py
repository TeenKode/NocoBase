import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from initial_login import DEFAULT_USERNAME, prompt, read_login, valid_password


class InitialLoginTests(unittest.TestCase):
    def test_interactive_entry_retries_and_preserves_password(self):
        terminal = io.StringIO()
        with patch.object(terminal, "readline", side_effect=["bad user\n", "School_admin\n"]):
            with patch("initial_login.getpass.getpass",
                       side_effect=["short", "Пароль #7", "different", "Пароль #7", "Пароль #7"]):
                self.assertEqual(prompt(terminal), ("School_admin", "Пароль #7"))
        self.assertIn("не совпали", terminal.getvalue())
        self.assertNotIn("Пароль #7", terminal.getvalue())

    def test_terminal_eof_and_password_validation(self):
        with self.assertRaises(EOFError):
            prompt(io.StringIO())
        for value in ("short", "all\x00bad\n", " " * 8):
            self.assertFalse(valid_password(value))

    def test_headless_generates_password(self):
        script = Path(__file__).with_name("initial_login.py")
        result = subprocess.run([sys.executable, str(script)], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, start_new_session=True, check=True)
        username, password = result.stdout.splitlines()
        self.assertEqual(username, DEFAULT_USERNAME)
        self.assertRegex(password, r"^[a-f0-9]{48}$")

    def test_protected_file_supports_custom_and_legacy_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "login"
            for username, password in ((DEFAULT_USERNAME, "a" * 48), ("School_admin", "Пароль #7 ")):
                path.write_text(f"Username: {username}\nPassword: {password}\n", encoding="utf-8")
                path.chmod(0o600)
                if os.geteuid() == 0:
                    self.assertEqual(read_login(path), (username, password))
                else:
                    with self.assertRaisesRegex(ValueError, "root-owned"):
                        read_login(path)
            link = path.with_name("symlink")
            link.symlink_to(path)
            with self.assertRaises(OSError):
                read_login(link)


if __name__ == "__main__":
    unittest.main()
