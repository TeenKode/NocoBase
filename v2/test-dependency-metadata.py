import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("metadata", Path(__file__).with_name("check-dependency-metadata.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class MetadataTest(unittest.TestCase):
    def test_allowed_registries(self):
        for host in ("registry.npmjs.org", "registry.yarnpkg.com"):
            module.validate(json.dumps({"private": True}), '# yarn lockfile v1\nx@1:\n  resolved "https://' + host + '/x/-/x-1.tgz#abc"\n')

    def test_reject_unsafe_resolutions(self):
        for url in ("http://registry.npmjs.org/x", "https://user:pass@registry.npmjs.org/x",
                    "https://registry.npmjs.org/x?token=secret", "https://example.test/x",
                    "git+ssh://example.test/x", "file:../secret"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                module.validate('{"private":true}', '# yarn lockfile v1\nx@1:\n  resolved "' + url + '"\n')

    def test_exact_upstream_sheetjs_archive(self):
        for suffix in ("", "#" + "a" * 40):
            module.validate('{"private":true}', '# yarn lockfile v1\nx@1:\n  resolved "' + module.SHEETJS + suffix + '"\n')
        for url in (module.SHEETJS.replace("0.20.3", "0.20.2"),
                    module.SHEETJS + "?token=secret",
                    module.SHEETJS + "#invalid",
                    "https://cdn.sheetjs.com/other.tgz"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                module.validate('{"private":true}', '# yarn lockfile v1\nx@1:\n  resolved "' + url + '"\n')

    def test_secret_and_local_manifest(self):
        for manifest in ('{"private":true,"APP_KEY":"secret"}',
                         '{"private":true,"dependencies":{"x":"file:../private"}}'):
            with self.assertRaises(ValueError):
                module.validate(manifest, "# yarn lockfile v1\n")

if __name__ == "__main__":
    unittest.main()
