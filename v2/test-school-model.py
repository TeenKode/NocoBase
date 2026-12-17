import importlib.util
import copy
import re
import json
from unittest.mock import Mock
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

    def test_native_verification_contract(self):
        definition = school.collection(*school.REGISTRIES[1])
        fields = [{"name": "id", "interface": "snowflakeId", "type": "snowflakeId"}]
        fields += [{"name": f["name"], "interface": f["interface"], "type": "string"}
                   for f in definition["fields"]]
        response = {"data": {"verify": {"valid": True, "issues": [],
                     "data": {"name": definition["name"], "template": "general", "fields": fields}}}}
        school.verify_collection(definition, response)
        for mutate in (
            lambda x: x.clear(),
            lambda x: x["data"].pop("verify"),
            lambda x: x["data"]["verify"].update(valid=1),
            lambda x: x["data"]["verify"].update(issues=["invalid"]),
            lambda x: x["data"]["verify"]["data"].update(name="other"),
            lambda x: x["data"]["verify"]["data"].update(template="tree"),
            lambda x: x["data"]["verify"]["data"]["fields"].pop(0),
            lambda x: x["data"]["verify"]["data"]["fields"].pop(),
            lambda x: x["data"]["verify"]["data"]["fields"].append(fields[0]),
            lambda x: x["data"]["verify"]["data"]["fields"][-1].update(interface="input"),
            lambda x: x["data"]["verify"]["data"]["fields"][-1].update(type=None),
        ):
            bad = copy.deepcopy(response)
            mutate(bad)
            with self.assertRaises(ValueError):
                school.verify_collection(definition, bad)

    def test_dated_domain_types_and_distinct_representation(self):
        definitions = {entry[0]: school.collection(*entry) for entry in school.REGISTRIES}
        self.assertEqual(len(definitions), 41)
        def field(collection, name):
            return next(f for f in definitions[collection]["fields"] if f["name"] == name)
        self.assertEqual(field("schoolRepresentationPeriods", "representative")["target"], "schoolPeople")
        self.assertEqual(field("schoolPersonRelations", "relationKind")["target"], "schoolRelationKinds")
        self.assertEqual(field("schoolAssignments", "employmentPeriod")["target"], "schoolEmploymentPeriods")
        rate = field("schoolWorkloadFacts", "rate")
        self.assertEqual((rate["type"], rate["precision"], rate["scale"]), ("decimal", 10, 4))
        self.assertEqual([r["name"] for r in rate["validators"]], ["min", "precision"])
        self.assertEqual(field("schoolWorkloadFacts", "minutesPerWeek")["validators"][0]["args"], {"limit": 0})
        for name in ("schoolRoleKinds", "schoolRelationKinds", "schoolEducationFormKinds", "schoolEmploymentKinds",
                     "schoolSupportKinds", "schoolMealKinds"):
            code = field(name, "code")
            self.assertIs(code["allowNull"], False)
            self.assertIs(code["unique"], True)
            self.assertEqual(code["validators"][0]["name"], "required")

    def test_support_schema_is_minimal_and_separate(self):
        definitions = {entry[0]: school.collection(*entry) for entry in school.REGISTRIES}
        for name, relation, target in (
            ("schoolEligibilityPeriods", "supportKind", "schoolSupportKinds"),
            ("schoolMealCoveragePeriods", "mealKind", "schoolMealKinds"),
        ):
            fields = {f["name"]: f for f in definitions[name]["fields"]}
            self.assertEqual(set(fields), {"title", "startsOn", "endsBefore", "person", "department", relation})
            self.assertEqual(fields["person"]["target"], "schoolPeople")
            self.assertEqual(fields["department"]["target"], "departments")
            self.assertEqual(fields[relation]["target"], target)
            self.assertEqual(fields["startsOn"]["interface"], "dateOnly")
            self.assertEqual(fields["endsBefore"]["interface"], "dateOnly")
            self.assertTrue(all(fields[k]["onDelete"] == "RESTRICT" for k in ("person", "department", relation)))

    def test_form_version_shape_and_legacy_draft_unchanged(self):
        definitions = {entry[0]: school.collection(*entry) for entry in school.REGISTRIES}
        forms = definitions['schoolReportFormVersions']
        self.assertEqual(forms['template'], 'general')
        fields = {f['name']: f for f in forms['fields']}
        self.assertEqual(set(fields), {'title', 'formCode', 'formVersion', 'catalogSha256'})
        self.assertTrue(all(f['interface'] == 'input' and 'unique' not in f for f in fields.values()))
        for key in ('title', 'formCode', 'formVersion'):
            self.assertIs(fields[key]['allowNull'], False)
            self.assertEqual([rule['name'] for rule in fields[key]['validators']], ['required', 'pattern'])
        digest = fields['catalogSha256']
        self.assertIs(digest['allowNull'], True)
        regex = digest['validators'][0]['args']['regex']
        self.assertIsNotNone(re.search(regex, 'a'*64))
        for invalid in ('a'*63, 'a'*65, 'A'*64, 'g'*64, 'a'*64+'\n'):
            self.assertIsNone(re.search(regex, invalid))
        from report_versions_ci import OLD_DRAFT
        self.assertEqual(definitions['schoolReportDrafts'], school.collection(*OLD_DRAFT))

    def test_form_links_create_only_native_scalar_fields(self):
        definitions = {entry[0]: school.collection(*entry) for entry in school.REGISTRIES}
        bridge = definitions[school.REPORT_SELECTIONS]
        fields = {f["name"]: f for f in bridge["fields"]}
        self.assertEqual(set(fields), {"title", "draftId", "formDefinitionId"})
        for key in ("draftId", "formDefinitionId"):
            field = fields[key]
            self.assertEqual((field["interface"], field["type"]), ("integer", "bigInt"))
            self.assertIs(field["allowNull"], False)
            self.assertEqual(field["validation"], {"type": "string"})
            self.assertEqual([v["name"] for v in field["validators"]], ["required", "pattern"])
            self.assertIs(field["uiSchema"]["x-component-props"]["stringMode"], True)
            for unsupported in ("unique", "target", "reverseField", "references"):
                self.assertNotIn(unsupported, field)
        self.assertFalse(any(f.get("target") == school.REPORT_SELECTIONS
                             for registry in definitions.values() for f in registry["fields"]))

    def test_report_link_id_acceptance_catches_unsafe_json_numbers(self):
        from report_selection_ci import id_text
        self.assertEqual(id_text("9007199254741001"), "9007199254741001")
        self.assertEqual(id_text(713701), "713701")
        for bad in (9007199254741001, 0, -1, True, {}, "1.2", " 1", "9223372036854775808"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                id_text(bad)

    def test_form_permissions_defaults_are_narrow_and_replay_preserves_existing(self):
        resource = {'name': school.REPORT_FORMS, 'dataSourceKey': 'main',
                    'usingActionsConfig': True, 'actions': [{'name': 'view'}]}
        saved = {'admin': [resource.copy()], 'member': []}
        writes = []

        def api_call(action, values=None, **query):
            if action == 'roles:applyDataPermissions':
                self.assertEqual(query, {'filterByTk': 'member'})
                name = query['filterByTk']
                self.assertEqual(values, {'dataSourceKey': 'main', 'resources': [{
                    'name': school.REPORT_FORMS, 'usingActionsConfig': True, 'actions': [],
                }]})
                writes.append(name)
                saved[name] = [dict(values['resources'][0], dataSourceKey='main')]
                return {}
            role = action.split('/')[1]
            self.assertEqual(action, f'roles/{role}/resources:list')
            self.assertEqual(json.loads(query['filter']), {'name': school.REPORT_FORMS, 'dataSourceKey': 'main'})
            self.assertEqual(query['appends'], 'actions')
            return {'data': saved[role]}
        api = Mock()
        api.call.side_effect = api_call
        school.configure_report_defaults(api)
        school.configure_report_defaults(api)
        self.assertEqual(writes, ['member'])
        self.assertEqual(saved['admin'], [resource])

    def test_form_permissions_default_fail_fast_on_absent_or_malformed_readback(self):
        for result in (None, {}, {'data': 'broken'}, {'data': []},
                       {'data': [{'name': school.REPORT_FORMS, 'dataSourceKey': 'main',
                                  'usingActionsConfig': True, 'actions': [{'name': 'view'}]}]}):
            with self.subTest(result=result):
                api = Mock()
                api.call.side_effect = [{'data': []}, {}, result]
                with self.assertRaises(ValueError):
                    school.configure_report_defaults(api)

    def test_configure_stops_before_navigation_on_invalid_evidence(self):
        api = Mock()
        api.call.return_value = {"data": {}}
        with self.assertRaises(ValueError):
            school.configure(api)
        api.call.assert_called_once_with("collections:apply", school.collection(*school.REGISTRIES[0]))

    def test_site_reader_has_separate_navigation_group(self):
        payload = school.page("schoolSites", "Корпуса", ["title"], None)
        self.assertEqual(payload["navigation"]["group"]["title"], "Справочники")
        self.assertEqual(payload["tabs"][0]["blocks"][0]["collection"], "schoolSites")
        self.assertEqual(school.page("schoolPeople", "Люди", ["title"], None)["navigation"]["group"]["title"],
                         "Школьные реестры")


if __name__ == "__main__":
    unittest.main()
