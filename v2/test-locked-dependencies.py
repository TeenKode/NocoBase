import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("locked", Path(__file__).with_name("prepare-locked-dependencies.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class LockedTests(unittest.TestCase):
    def test_digest_and_tamper(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            expected = {}
            for name in mod.NAMES:
                (path / name).write_text(name)
                expected[name] = hashlib.sha256(name.encode()).hexdigest()
            mod.verify(path, expected)
            (path / "yarn.lock").write_text("modified")
            with self.assertRaises(ValueError):
                mod.verify(path, expected)
            (path / "yarn.lock").unlink()
            (path / "yarn.lock").symlink_to(path / "package.json")
            with self.assertRaises(ValueError):
                mod.verify(path, expected)

    def test_repository_snapshot(self):
        directory = Path(__file__).with_name("dependencies")
        expected = mod.checksums(directory / "SHA256SUMS")
        mod.verify(directory, expected)

    def test_manifest(self):
        manifest = Path(__file__).with_name("dependencies") / "SHA256SUMS"
        self.assertEqual(set(mod.checksums(manifest)), set(mod.NAMES))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sum"
            path.write_text("a" * 64 + "  ../escape\n")
            with self.assertRaises(ValueError):
                mod.checksums(path)

if __name__ == "__main__":
    unittest.main()
