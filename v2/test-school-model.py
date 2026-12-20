import importlib.util
import copy
from contextlib import redirect_stdout
import io
import re
import json
from unittest.mock import MagicMock, Mock, patch
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("school_model", Path(__file__).with_name("school-model.py"))
school = importlib.util.module_from_spec(spec)
spec.loader.exec_module(school)


class ModelTests(unittest.TestCase):
    def test_catalog_names_match_unchanged_literal_inventory_admission(self):
        from domain_period_inventory import (
            PERIOD_TABLES, _registry_definitions, validate_inventory, validate_report_inventory,
        )
        source = Path(school.__file__)
        literal = _registry_definitions(source)
        self.assertEqual(literal, school.REGISTRIES)
        self.assertEqual([entry[1] for entry in literal if entry[0] == school.SITES], [school.CATALOG_TITLE])
        self.assertEqual(validate_inventory(source), len(PERIOD_TABLES))
        validate_report_inventory(source)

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

    def test_configure_stops_after_first_invalid_collection_evidence(self):
        fixture = CatalogFixture()
        fixture.invalid_collection = True
        with self.assertRaises(ValueError):
            fixture.configure()
        self.assertEqual([action for action, _, _ in fixture.calls], [
            "flowSurfaces:listNavigationTargets", "uiLayouts:get", "desktopRoutes:list", "collections:apply"])
        self.assertEqual(fixture.writes, [("collections:apply", school.collection(*school.REGISTRIES[1]), {})])

    def test_site_reader_has_separate_navigation_group(self):
        payload = school.page("schoolSites", "Корпуса", ["title"], None)
        self.assertEqual(payload["navigation"]["group"]["title"], "Справочники")
        self.assertEqual(payload["tabs"][0]["blocks"][0]["collection"], "schoolSites")
        self.assertEqual(school.page("schoolPeople", "Люди", ["title"], None)["navigation"]["group"]["title"],
                         "Школьные реестры")



GROUP = "9007199254741000"
PAGE = "9007199254741001"
TAB = "9007199254741003"
DECOY = "9007199254741004"
GROUP_SCHEMA = "group000001"
PAGE_SCHEMA = "schema00001"
TAB_SCHEMA = "tabs0000001"
PAGE_MODEL = "page0000001"
FIXTURE_ROLE = school.READER_ROLE
DESKTOP = {"uid": "admin-layout-model", "layoutType": "desktop", "routePath": "/admin",
           "routeName": "admin", "authCheck": True}
MOBILE = {"uid": "mobile-layout-model", "layoutType": "mobile", "routePath": "/mobile",
          "routeName": "mobile", "authCheck": True}


def native_route(ident, parent, title, kind, schema, member=DESKTOP):
    return {"id": ident, "parentId": parent, "title": title, "type": kind, "schemaUid": schema,
            "hideInMenu": False, "hidden": False, "uiLayouts": [dict(member, enabled=True)]}


def native_catalog():
    group = native_route(GROUP, None, school.CATALOG_GROUP, "group", GROUP_SCHEMA)
    page = native_route(PAGE, GROUP, school.CATALOG_TITLE, "flowPage", PAGE_SCHEMA)
    group["hidden"] = page["hidden"] = None
    tab = native_route(TAB, PAGE, school.CATALOG_TAB, "tabs", TAB_SCHEMA)
    page["enableTabs"] = tab["hideInMenu"] = False
    tab["hidden"] = True
    return [group, page, tab]


def native_surface(routes):
    _, page, tab = routes
    readback = copy.deepcopy(page)
    readback.pop("uiLayouts")
    child = copy.deepcopy(tab)
    child.pop("uiLayouts")
    readback["children"] = [child]
    table = {"uid": "table000001", "use": "TableBlockModel",
             "stepParams": {"resourceSettings": {"init": {"dataSourceKey": "main", "collectionName": school.SITES}}}}
    grid = {"uid": "grid0000001", "use": "BlockGridModel", "subModels": {"items": [table]}}
    tab_model = {"uid": TAB_SCHEMA, "use": "RouteModel", "subModels": {"grid": grid}}
    tree = {"uid": PAGE_MODEL, "use": "RootPageModel", "subModels": {"tabs": [tab_model]}}
    return {"data":{"target": {"uid": PAGE_MODEL, "kind": "page", "locator": {"pageSchemaUid": PAGE_SCHEMA}},
                    "tree": tree, "pageRoute": readback, "nodeMap": {}}}


class CatalogFixture:
    READS = {"flowSurfaces:listNavigationTargets", "uiLayouts:get", "desktopRoutes:list", "flowSurfaces:get"}
    BLUEPRINT = "flowSurfaces:applyBlueprint"
    BIND = f"roles/{FIXTURE_ROLE}/desktopRoutes:set"

    def __init__(self, present=False):
        self.registry_plan = school.REGISTRIES[1:2]
        self.routes = [native_route(DECOY, None, "Другой учебный раздел", "flowPage", "other000001", MOBILE)]
        if present:
            self.routes += native_catalog()
        self.surface = native_surface(native_catalog())
        self.nav = {"data": {"version": "1", "capabilities": {"multiPortal": False}, "targets": [
            dict(DESKTOP, kind="layout", default=True, layoutUid=DESKTOP["uid"]),
            dict(MOBILE, kind="layout", layoutUid=MOBILE["uid"])]}}
        self.layout = {"data": dict(DESKTOP, enabled=True)}
        self.created = {"data": {"mode": "create", "version": "1",
                                 "target": {"pageSchemaUid": PAGE_SCHEMA, "pageUid": PAGE_MODEL},
                                 "surface": self.surface["data"]}}
        self.calls = []
        self.inventory_change = lambda payload: payload
        self.collection_change = lambda: None
        self.blueprint_change = lambda: self.routes.extend(native_catalog())
        self.invalid_collection = False

    @property
    def writes(self):
        return [hit for hit in self.calls if hit[0] not in self.READS]

    def configure(self):
        # Retain actual configure sequencing and binding. Other registry
        # configurations are exercised by their existing unit/native cases.
        with patch.object(school, "REGISTRIES", self.registry_plan), redirect_stdout(io.StringIO()):
            school.configure(self)

    def call(self, action, values=None, **query):
        self.calls.append((action, copy.deepcopy(values), query))
        if action == "flowSurfaces:listNavigationTargets":
            assert values == {} and not query
            return copy.deepcopy(self.nav)
        if action == "uiLayouts:get":
            assert values is None and query == {"filterByTk": DESKTOP["uid"]}
            return copy.deepcopy(self.layout)
        if action == "desktopRoutes:list":
            assert values is None and query == {
                "page": 1, "pageSize": 200, "tree": "false", "appends": "uiLayouts"}
            count = len(self.routes)
            payload = {"data": copy.deepcopy(self.routes),
                       "meta": {"page": 1, "pageSize": 200, "count": count, "totalPage": int(bool(count))}}
            return self.inventory_change(payload)
        if action == "flowSurfaces:get":
            assert values is None and query == {"pageSchemaUid": PAGE_SCHEMA}
            return copy.deepcopy(self.surface)
        if action == "collections:apply":
            self.collection_change()
            if self.invalid_collection:
                return {"data": {}}
            return {"data": {"verify": {"valid": True, "issues": [], "data": {
                "name": values["name"], "template": values["template"],
                "fields": [{"name": "id", "type": "snowflakeId"}] + [
                    dict(f, type=f.get("type", {"m2o":"belongsTo","checkbox":"boolean","input":"string"}[f["interface"]]))
                    for f in values["fields"]],
            }}}}
        if action == self.BLUEPRINT:
            assert not query
            if values == school.page(school.SITES, school.CATALOG_TITLE, ["title", "code", "published"], None):
                self.blueprint_change()
                return copy.deepcopy(self.created)
            assert values == school.page("schoolOrganizations", "Юридические лица", ["title", "code"], None)
            self.routes.extend([
                native_route(1001, None, "Школьные реестры", "group", "other000002"),
                native_route(1002, 1001, "Юридические лица", "flowPage", "other000003"),
                native_route(1003, 1002, "Реестр", "tabs", "other000004"),
            ])
            return {}
        if action == "roles:list":
            return {"data": [{"name": FIXTURE_ROLE}]}
        if action == "dataSources/main/rolesResourcesScopes:list":
            return {"data": [{"id": "15"}]}
        if action == "roles:applyDataPermissions":
            return {}
        if action == self.BIND:
            assert not query and values == [GROUP, PAGE]
            return {}
        raise AssertionError("Unexpected stock action in catalog fixture")


class CatalogSlotTests(unittest.TestCase):
    def prewrite_refusal(self, fixture):
        with self.assertRaises(ValueError):
            fixture.configure()
        self.assertEqual(fixture.writes, [])
        self.assertTrue(fixture.calls)
        self.assertTrue(all(call[0] in CatalogFixture.READS for call in fixture.calls))

    def test_stock_default_desktop_scope_before_any_mutation(self):
        for name, change in (
            ("wrong envelope", lambda f: f.nav.pop("data")),
            ("wrong version", lambda f: f.nav["data"].update(version=1)),
            ("multi-portal", lambda f: f.nav["data"]["capabilities"].update(multiPortal=True)),
            ("multi-portal not typed", lambda f: f.nav["data"]["capabilities"].update(multiPortal=0)),
            ("missing capabilities", lambda f: f.nav["data"].pop("capabilities")),
            ("missing admin", lambda f: f.nav["data"]["targets"].pop(0)),
            ("duplicate admin", lambda f: f.nav["data"]["targets"].append(f.nav["data"]["targets"][0])),
            ("second default", lambda f: f.nav["data"]["targets"][1].update(default=True)),
            ("alias admin path", lambda f: f.nav["data"]["targets"][1].update(routePath="/admin")),
            ("default not typed", lambda f: f.nav["data"]["targets"][0].update(default=1)),
            ("not a desktop", lambda f: f.nav["data"]["targets"][0].update(layoutType="mobile")),
            ("not admin route", lambda f: f.nav["data"]["targets"][0].update(routePath="/other")),
            ("not authenticated", lambda f: f.nav["data"]["targets"][0].update(authCheck=False)),
            ("fallback only", lambda f: f.layout.update(data=None)),
            ("layout disabled", lambda f: f.layout["data"].update(enabled=False)),
            ("layout active is number", lambda f: f.layout["data"].update(enabled=1)),
            ("stored wrong UID", lambda f: f.layout["data"].update(uid="mobile-layout-model")),
        ):
            with self.subTest(name=name):
                fixture = CatalogFixture()
                change(fixture)
                self.prewrite_refusal(fixture)

    def test_complete_counted_flat_route_inventory_before_any_mutation(self):
        for name, mutate in (
            ("bare list", lambda r: r["data"]),
            ("missing metadata", lambda r: r["data"].pop() and {"data": r["data"]}),
            ("simple pagination", lambda r: {"data": r["data"], "meta": {"hasNext": False}}),
            ("unexpected cursor", lambda r: (r["meta"].update(hasNext=False), r)[1]),
            ("other page", lambda r: (r["meta"].update(page=2), r)[1]),
            ("resized page", lambda r: (r["meta"].update(pageSize=199), r)[1]),
            ("partial page", lambda r: (r["meta"].update(count=2), r)[1]),
            ("another page exists", lambda r: (r["meta"].update(totalPage=2), r)[1]),
            ("float count", lambda r: (r["meta"].update(count=1.0), r)[1]),
            ("boolean count", lambda r: (r["meta"].update(count=True), r)[1]),
            ("nested routes", lambda r: (r["data"][0].update(children=[]), r)[1]),
            ("projected title omitted", lambda r: (r["data"][0].pop("title"), r)[1]),
            ("parent omitted", lambda r: (r["data"][0].pop("parentId"), r)[1]),
        ):
            with self.subTest(name=name):
                fixture = CatalogFixture()
                fixture.inventory_change = mutate
                self.prewrite_refusal(fixture)
        fixture = CatalogFixture()
        fixture.routes = [dict(fixture.routes[0], id=i+1) for i in range(200)]
        self.prewrite_refusal(fixture)
        fixture.routes = fixture.routes[:197]  # Cannot prove a three-row readback at the full-page boundary.
        self.prewrite_refusal(fixture)

    def test_budget_covers_all_planned_stock_pages_before_writes(self):
        for present, boundary in ((False, 194), (True, 197)):
            for allowed in (False, True):
                with self.subTest(catalog_already_present=present, allowed=allowed):
                    fixture = CatalogFixture(present=present)
                    fixture.registry_plan = school.REGISTRIES[:2]
                    start = boundary - int(allowed)
                    fixture.routes.extend(dict(fixture.routes[0], id=i + 100, title="Другой учебный пункт")
                                          for i in range(start - len(fixture.routes)))
                    self.assertEqual(len(fixture.routes), start)
                    if not allowed:
                        self.prewrite_refusal(fixture)
                        continue
                    fixture.configure()
                    self.assertEqual(len(fixture.routes), 199)
                    blueprints = [body["navigation"]["item"]["title"] for action, body, _ in fixture.writes
                                  if action == fixture.BLUEPRINT]
                    self.assertEqual(blueprints, (["Юридические лица"] if present else
                                                  [school.CATALOG_TITLE, "Юридические лица"]))

    def test_route_identity_exactness_and_label_collisions(self):
        self.assertEqual(float(GROUP), float(PAGE))
        self.assertNotEqual(school.route_id(GROUP), school.route_id(PAGE))
        self.assertEqual(school.route_id(2**53 - 1), "9007199254740991")
        self.assertEqual(school.route_id("9223372036854775807"), "9223372036854775807")
        for bad in (True, False, 1.0, 0, -1, int(GROUP), "01", "", "1\n", " 1", "1.0",
                    "9223372036854775808", "١", None, []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                school.route_id(bad)
        fixture = CatalogFixture()
        fixture.routes[0]["id"] = 17
        fixture.routes.append(dict(fixture.routes[0], id="17"))
        self.prewrite_refusal(fixture)
        fixture = CatalogFixture(present=True)
        fixture.routes[0]["schemaUid"] = PAGE_SCHEMA
        self.prewrite_refusal(fixture)

    def test_foreign_slot_sibling_tab_layout_or_parent_stops_before_any_write(self):
        for name, change in (
            ("group only", lambda f: f.routes.pop(2)),
            ("page only", lambda f: f.routes.pop(1)),
            ("same name foreign group", lambda f: f.routes[1].update(type="flowPage")),
            ("nested group", lambda f: f.routes[1].update(parentId=DECOY)),
            ("hidden menu", lambda f: f.routes[1].update(hideInMenu=True)),
            ("hidden page", lambda f: f.routes[2].update(hideInMenu=True)),
            ("group hidden flag", lambda f: f.routes[1].update(hidden=True)),
            ("page hidden flag", lambda f: f.routes[2].update(hidden=True)),
            ("page hidden number", lambda f: f.routes[2].update(hidden=0)),
            ("group hidden omitted", lambda f: f.routes[1].pop("hidden")),
            ("implicit tab omitted hidden flag", lambda f: f.routes[3].pop("hidden")),
            ("missing group locator", lambda f: f.routes[1].pop("schemaUid")),
            ("non-flow page", lambda f: f.routes[2].update(type="page")),
            ("root page same title", lambda f: f.routes[2].update(parentId=None)),
            ("wrong parent", lambda f: f.routes[2].update(parentId=DECOY)),
            ("duplicate reserved page elsewhere", lambda f: f.routes[0].update(title=school.CATALOG_TITLE)),
            ("duplicate reserved group elsewhere", lambda f: f.routes[0].update(title=school.CATALOG_GROUP)),
            ("same number collision in parent", lambda f: f.routes[2].update(parentId=PAGE)),
            ("foreign sibling granted by native set", lambda f: f.routes[0].update(parentId=GROUP)),
            ("foreign tab granted by native set", lambda f: f.routes[0].update(parentId=PAGE)),
            ("child under sole tab", lambda f: f.routes[0].update(parentId=TAB)),
            ("mobile page", lambda f: f.routes[2].update(uiLayouts=[MOBILE])),
            ("dual layout tab", lambda f: f.routes[3]["uiLayouts"].append(MOBILE)),
            ("unknown group membership", lambda f: f.routes[1].pop("uiLayouts")),
        ):
            with self.subTest(name=name):
                fixture = CatalogFixture(present=True)
                change(fixture)
                self.prewrite_refusal(fixture)

    def test_exact_stored_model_and_bound_surface_identity_before_writes(self):
        def parts(doc):
            tree = doc["tree"]
            tab = tree["subModels"]["tabs"][0]
            grid = tab["subModels"]["grid"]
            table = grid["subModels"]["items"][0]
            return tree, tab, grid, table, table["stepParams"]["resourceSettings"]["init"]
        for name, change in (
            ("wrong locator", lambda d: d["target"]["locator"].update(pageSchemaUid=TAB_SCHEMA)),
            ("not a page target", lambda d: d["target"].update(kind="tab")),
            ("wrong route ID", lambda d: d["pageRoute"].update(id=DECOY)),
            ("wrong route parent", lambda d: d["pageRoute"].update(parentId=DECOY)),
            ("wrong stored child", lambda d: d["pageRoute"]["children"][0].update(id=DECOY)),
            ("saved page hidden versus flat null", lambda d: d["pageRoute"].update(hidden=True)),
            ("saved page visible numeric flag", lambda d: d["pageRoute"].update(hideInMenu=0)),
            ("saved tab hidden flag differs", lambda d: d["pageRoute"]["children"][0].update(hidden=False)),
            ("saved tab omits hideInMenu", lambda d: d["pageRoute"]["children"][0].pop("hideInMenu")),
            ("wrong tree UID", lambda d: parts(d)[0].update(uid=TAB_SCHEMA)),
            ("wrong root model", lambda d: parts(d)[0].update(use="RootPageTabModel")),
            ("wrong saved tab", lambda d: parts(d)[1].update(uid=GROUP_SCHEMA)),
            ("extra saved tab", lambda d: parts(d)[0]["subModels"]["tabs"].append(parts(d)[1])),
            ("extra saved table", lambda d: parts(d)[2]["subModels"]["items"].append(parts(d)[3])),
            ("wrong block type", lambda d: parts(d)[3].update(use="ListBlockModel")),
            ("aliased model ID", lambda d: parts(d)[3].update(uid=parts(d)[2]["uid"])),
            ("wrong source", lambda d: parts(d)[4].update(dataSourceKey="second")),
            ("wrong collection", lambda d: parts(d)[4].update(collectionName="schoolPeople")),
        ):
            with self.subTest(name=name):
                f = CatalogFixture(present=True)
                change(f.surface["data"])
                self.prewrite_refusal(f)
                self.assertEqual(f.calls[-1], ("flowSurfaces:get", None, {"pageSchemaUid": PAGE_SCHEMA}))

    def test_empty_slot_creates_once_and_existing_reapply_never_recreates(self):
        fixture = CatalogFixture()
        unrelated = copy.deepcopy(fixture.routes[0])
        fixture.configure()
        ordered = [call[0] for call in fixture.calls]
        self.assertEqual(ordered.count(fixture.BLUEPRINT), 1)
        created = ordered.index(fixture.BLUEPRINT)
        bound = ordered.index(fixture.BIND)
        self.assertEqual(ordered[:4], ["flowSurfaces:listNavigationTargets", "uiLayouts:get",
                                      "desktopRoutes:list", "collections:apply"])
        self.assertEqual(ordered[created-3:created], [
            "flowSurfaces:listNavigationTargets", "uiLayouts:get", "desktopRoutes:list"])
        self.assertIn("flowSurfaces:get", ordered[created+1:bound])
        self.assertEqual(fixture.routes[0], unrelated)
        exact = copy.deepcopy((fixture.routes, fixture.surface))
        fixture.calls.clear()
        fixture.configure()
        self.assertNotIn(fixture.BLUEPRINT, [hit[0] for hit in fixture.calls])
        self.assertEqual(fixture.calls[3], ("flowSurfaces:get", None, {"pageSchemaUid": PAGE_SCHEMA}))
        self.assertEqual((fixture.routes, fixture.surface), exact)
        self.assertEqual([call for call in fixture.writes if call[0] == fixture.BIND],
                         [(fixture.BIND, [GROUP, PAGE], {})])

    def test_recheck_refuses_changed_slot_after_collections_without_catalog_write_or_reader(self):
        fixture = CatalogFixture()
        fixture.collection_change = lambda: fixture.routes[0].update(title=school.CATALOG_GROUP)
        with self.assertRaises(ValueError):
            fixture.configure()
        self.assertTrue(fixture.writes)
        self.assertEqual({call[0] for call in fixture.writes}, {"collections:apply"})

    def test_uncertain_create_never_retries_or_binds_reader(self):
        for name, damage in (
            ("missing creation result", lambda f: f.created.update(data=None)),
            ("wrong native mode", lambda f: f.created["data"].update(mode="replace")),
            ("creation missing surface receipt", lambda f: f.created["data"].pop("surface")),
            ("different reported page UID", lambda f: f.created["data"]["target"].update(pageUid=TAB_SCHEMA)),
            ("different reported schema", lambda f: f.created["data"]["target"].update(pageSchemaUid=TAB_SCHEMA)),
            ("not persisted", lambda f: setattr(f,"blueprint_change",lambda: None)),
            ("changed unrelated row", lambda f: setattr(f,"blueprint_change",lambda: (
                f.routes.extend(native_catalog()), f.routes[0].update(title="Подмена")))),
            ("extra created unrelated row", lambda f: setattr(f,"blueprint_change",lambda: (
                f.routes.extend(native_catalog()), f.routes.append(dict(f.routes[0], id=73))))),
        ):
            with self.subTest(name=name):
                fixture = CatalogFixture()
                damage(fixture)
                with self.assertRaises(ValueError):
                    fixture.configure()
                actions = [hit[0] for hit in fixture.writes]
                self.assertEqual(actions.count(fixture.BLUEPRINT), 1)
                self.assertEqual(set(actions), {"collections:apply", fixture.BLUEPRINT})

    def test_catalog_wire_rejects_duplicate_keys_non_json_and_oversize(self):
        for bad in (b'{"data":{},"data":[]}', b'{"data":{"id":NaN}}', b'{"data":{"sort":1e999}}', b'{', bytes([255])):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError,"Некорректный ответ"):
                school.catalog_json(bad)
        self.assertEqual(school.catalog_json(b'{"data":{"id":"9007199254741001"}}')["data"]["id"], PAGE)
        api = school.Api.__new__(school.Api)
        api.opener = MagicMock()
        api.base = "https://127.0.0.1:18443/api/"
        api.synthetic = True
        with patch.object(school, "ROUTE_RESPONSE_LIMIT", 6):
            response = api.opener.open.return_value.__enter__.return_value
            response.read.return_value = b"1234567"
            with self.assertRaisesRegex(ValueError, "превышает лимит"):
                api.call("desktopRoutes:list")
            response.read.assert_called_once_with(7)


if __name__ == "__main__":
    unittest.main()
