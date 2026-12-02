"""Unit tests and reviewed snapshot regression for offline inventory."""
import base64
import importlib.util
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("inventory", HERE / "offline-mirror-inventory.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
SRI = "sha512-" + base64.b64encode(bytes(64)).decode()
HEADER = "# yarn lockfile v1\n"


def entry(package="test", scope="", version="1.2.3", integrity=SRI, sha="a" * 40, url=None):
    full = f"{scope}/{package}" if scope else package
    url = url or f"https://registry.npmjs.org/{full}/-/{package}-{version}.tgz#{sha}"
    text = f'"{full}@{version}":\n  version "{version}"\n  resolved "{url}"\n'
    return text + (f"  integrity {integrity}\n" if integrity is not None else "")


class InventoryTests(unittest.TestCase):
    def test_scoped_names_and_deduplication(self):
        result = mod.inventory(HEADER + entry() + entry(scope="@scope") + entry())
        self.assertEqual(result["lock_entries"], 3)
        self.assertEqual(result["unique_tarballs"], 2)
        self.assertEqual([x["name"] for x in result["tarballs"]],
                         ["@scope-test-1.2.3.tgz", "test-1.2.3.tgz"])

    def test_conflicting_filename_rejected(self):
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            mod.inventory(HEADER + entry() + entry(sha="b" * 40))

    def test_missing_or_invalid_integrity_rejected(self):
        for value in (None, "sha1-abc", "sha512-invalid", SRI[:-3] + "B=="):
            with self.subTest(value=value), self.assertRaises(ValueError):
                mod.inventory(HEADER + entry(integrity=value))

    def test_sheetjs_exception_is_explicit(self):
        result = mod.inventory(HEADER + entry("xlsx", version="0.20.3",
                                              url=mod.SHEETJS, integrity=None))
        self.assertEqual(result["missing_sha512"], 1)
        self.assertEqual(result["sheetjs_tarballs"], 1)
        for url in (mod.SHEETJS.replace("992725", "aa2725"),
                    mod.SHEETJS.replace("cdn.sheetjs.com", "evil.example")):
            with self.assertRaises(ValueError):
                mod.inventory(HEADER + entry("xlsx", version="0.20.3", url=url,
                                             integrity=None))

    def test_unapproved_paths_and_missing_fields(self):
        for url in ("https://registry.npmjs.org.evil.example/test/-/test-1.2.3.tgz#" + "a"*40,
                    "https://registry.npmjs.org/test/-/test-9.9.9.tgz#" + "a"*40,
                    "https://user@registry.npmjs.org/test/-/test-1.2.3.tgz#" + "a"*40,
                    "https://registry.npmjs.org/test/-/../test-1.2.3.tgz#" + "a"*40):
            with self.assertRaises(ValueError):
                mod.inventory(HEADER + entry(url=url))
        for bad in ('test:\n  version "1"\n', entry() + '  resolved "other"\n', ""):
            with self.assertRaises(ValueError):
                mod.inventory(HEADER + bad)

    def test_reviewed_lock_snapshot(self):
        result = mod.inventory((HERE / "dependencies" / "yarn.lock").read_text())
        self.assertEqual(result["unique_tarballs"], 896)
        self.assertEqual(result["npm_tarballs"], 895)
        self.assertEqual(result["sheetjs_tarballs"], 1)
        self.assertEqual(result["sha512_present"], 895)
        self.assertEqual(result["missing_sha512"], 1)


if __name__ == "__main__":
    unittest.main()
