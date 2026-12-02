import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("runtime", Path(__file__).with_name("validate-runtime.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class RuntimeTests(unittest.TestCase):
    def test_runtime_and_escape(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "runtime"
            for path in ("bin", "lib/node_modules/npm/bin", "lib/node_modules/yarn/bin"):
                (root / path).mkdir(parents=True, mode=0o755)
            for path in ("bin/node", "LICENSE", "lib/node_modules/npm/bin/npm-cli.js",
                         "lib/node_modules/npm/bin/npx-cli.js", "lib/node_modules/yarn/bin/yarn.js"):
                (root / path).touch(mode=0o755)
            (root / "lib/node_modules/yarn/package.json").write_text('{"name":"yarn","version":"1.22.22"}')
            for name, target in {"npm": "npm/bin/npm-cli.js", "npx": "npm/bin/npx-cli.js",
                                 "yarn": "yarn/bin/yarn.js", "yarnpkg": "yarn/bin/yarn.js"}.items():
                (root / "bin" / name).symlink_to("../lib/node_modules/" + target)
            mod.validate(root, "24.22.3")
            with self.assertRaises(ValueError):
                mod.validate(root, "22.0.0")
            bad = root / "bad"
            bad.symlink_to("/etc/passwd")
            with self.assertRaises(ValueError):
                mod.validate(root, "24.22.3")
            bad.unlink()
            (root / "bin/node").chmod(0o777)
            with self.assertRaises(ValueError):
                mod.validate(root, "24.22.3")

if __name__ == "__main__":
    unittest.main()
