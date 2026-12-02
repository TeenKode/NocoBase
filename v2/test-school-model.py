import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("school_model", Path(__file__).with_name("school-model.py"))
school = importlib.util.module_from_spec(spec)
spec.loader.exec_module(school)


class ModelTests(unittest.TestCase):
    def test_native_targets_are_created_before_relations(self):
        existing = {"departments"}
        for entry in school.REGISTRIES:
            definition = school.collection(*entry)
            name = definition["name"]
            self.assertNotIn(name, existing)
            fields = definition["fields"]
            self.assertEqual(len({field["name"] for field in fields}), len(fields))
            for field in fields:
                if field["interface"] == "m2o":
                    self.assertIn(field["target"], existing)
                    self.assertEqual(field["onDelete"], "RESTRICT")
            existing.add(name)

    def test_site_reader_has_separate_navigation_group(self):
        payload = school.page("schoolSites", "Корпуса", ["title"], None)
        self.assertEqual(payload["navigation"]["group"]["title"], "Справочники")
        self.assertEqual(payload["tabs"][0]["blocks"][0]["collection"], "schoolSites")
        self.assertEqual(school.page("schoolPeople", "Люди", ["title"], None)["navigation"]["group"]["title"],
                         "Школьные реестры")


if __name__ == "__main__":
    unittest.main()
