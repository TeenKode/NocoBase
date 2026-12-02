import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("bootstrap", Path(__file__).with_name("bootstrap-app.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class BootstrapTests(unittest.TestCase):
    def test_fresh_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            app, runtime, storage = (root / n for n in ("app", "runtime.env", "storage"))
            mod.fresh_paths(app, runtime, storage)
            runtime.symlink_to(root / "absent")
            with self.assertRaises(ValueError):
                mod.fresh_paths(app, runtime, storage)
            runtime.unlink()
            with self.assertRaises(ValueError):
                mod.fresh_paths(app, runtime, runtime)

    def test_reject_bad_inputs(self):
        mod.validate_inputs("otkrytie", "otkrytie", 13000, "a" * 48, "School_admin", "Пароль #1234")
        for args in (("bad;sql", "user", 13000, "a"*48, "School_admin", "b"*48),
                     ("db", "user", 0, "a"*48, "School_admin", "b"*48),
                     ("db", "user", 13000, "short", "School_admin", "b"*48),
                     ("db", "user", 13000, "a"*48, "School_admin", "a"*48),
                     ("db", "user", 13000, "a"*48, "bad;user", "safe-password"),
                     ("db", "user", 13000, "a"*48, "School_admin", "too\nshort")):
            with self.assertRaises(ValueError):
                mod.validate_inputs(*args)

    def test_environment_and_runtime(self):
        with patch.dict(os.environ, {"DB_PASSWORD": "secret", "INIT_ROOT_PASSWORD": "secret",
                                     "NODE_OPTIONS": "--bad", "APP_HOST": "0.0.0.0"}):
            env = mod.clean_environment()
            for key in ("DB_PASSWORD", "INIT_ROOT_PASSWORD", "NODE_OPTIONS", "APP_HOST"):
                self.assertNotIn(key, env)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "runtime.env"
            values = mod.runtime_values("db", "user", 13000, "a"*48, "School_admin")
            mod.write_runtime(path, values)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                mod.write_runtime(path, values)
            self.assertNotIn("INIT_ROOT_PASSWORD", path.read_text())
            self.assertIn("INIT_ROOT_USERNAME=School_admin\n", path.read_text())

    def test_database_gate(self):
        with patch.object(mod, "checked", return_value="db|user|UTF8|170007|true|false|0\n"):
            mod.verify_empty_db("db", "user", "a"*48, Path("/"), {})
        for value in ("db|user|UTF8|170007|true|false|1",
                      "db|user|SQL_ASCII|170007|true|false|0",
                      "db|user|UTF8|170007|true|true|0",
                      "db|user|UTF8|160007|true|false|0"):
            with patch.object(mod, "checked", return_value=value):
                with self.assertRaises(ValueError):
                    mod.verify_empty_db("db", "user", "a"*48, Path("/"), {})

if __name__ == "__main__":
    unittest.main()
