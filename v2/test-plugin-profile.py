import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("profile", Path(__file__).with_name("configure-plugins.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class ProfileTest(unittest.TestCase):
    def test_profile(self):
        version, required, disabled = module.load_profile()
        self.assertEqual(version, "2.2.53")
        for name in ("departments", "action-import", "action-export", "workflow", "backups"):
            self.assertIn(module.PREFIX + name, required)
        self.assertIn(module.PREFIX + "ai", disabled)
        self.assertFalse(set(required) & set(disabled))

    def test_bridge_marker_does_not_change_native_plugin_plan(self):
        source = Path(__file__).with_name("plugin-profile.json")
        profile = json.loads(source.read_text())
        self.assertEqual(profile.pop("otkrytieUpdateContract"), "signed-target-v1")
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "profile.json"
            legacy.write_text(json.dumps(profile))
            self.assertEqual(module.load_profile(legacy), module.load_profile(source))

    def test_native_list_and_plan(self):
        output = "log\n" + module.BEGIN + '\n[{"packageName":"a","enabled":true},{"packageName":"b","enabled":false}]\n' + module.END
        inventory = module.parse_list(output)
        self.assertEqual(module.plan(inventory, ["b"], ["a", "missing"]), (["b"], ["a"]))
        with self.assertRaises(ValueError):
            module.plan(inventory, ["missing"], [])
        with self.assertRaises(ValueError):
            module.parse_list("no markers")
        with self.assertRaises(ValueError):
            module.parse_list(output.replace('"enabled":true', '"enabled":"true"'))

if __name__ == "__main__":
    unittest.main()
