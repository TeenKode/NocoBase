"""Bootstrap the school registries with the native NocoBase modeling API."""
import argparse
import importlib.util
import os
import json
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

from domain_period_inventory import REPORT_SELECTIONS
from initial_login import read_login
from update_auth import read_session, require_root

REPORT_FORMS = "schoolReportFormVersions"
# Native default roles with generic data strategies. Only this new resource
# receives defaults; explicitly configured policies take precedence later.
REPORT_DEFAULT_ROLES = ("admin", "member")

# Stable collection names, build order, plain fields, and native many-to-one links.
# Dates refer to the period of an actual record, rather than its creation timestamp.
REGISTRIES = [
    ("schoolOrganizations", "Юридические лица", [("code", "Код", "input")], []),
    ("schoolSites", "Корпуса и площадки", [("code", "Код", "input"), ("published", "Показывать в справочнике", "checkbox")],
     [("organization", "Юридическое лицо", "schoolOrganizations"), ("department", "Подразделение", "departments")]),
    ("schoolReportingScopes", "Отчётные периметры", [("code", "Код", "input")],
     [("organization", "Юридическое лицо", "schoolOrganizations")]),
    ("schoolPeople", "Люди", [], []),
    ("schoolRoleKinds", "Виды ролей людей", [("code", "Код", "input")], []),
    ("schoolRelationKinds", "Виды родства и связей", [("code", "Код", "input")], []),
    ("schoolPersonRoles", "Роли людей", [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("person", "Человек", "schoolPeople"), ("department", "Подразделение", "departments"),
      ("roleKind", "Вид роли", "schoolRoleKinds")]),
    ("schoolPersonRelations", "Связи людей",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly"),
      ("legalRepresentation", "Законное представительство подтверждено", "checkbox")],
     [("person", "Человек", "schoolPeople"), ("relatedPerson", "Связанное лицо", "schoolPeople"),
      ("relationKind", "Вид связи", "schoolRelationKinds")]),
    ("schoolRepresentationPeriods", "Периоды законного представительства",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly"),
      ("basisReference", "Ссылка на основание", "input")],
     [("person", "Представляемое лицо", "schoolPeople"), ("representative", "Представитель", "schoolPeople")]),
    ("schoolAcademicYears", "Учебные годы", [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")], []),
    ("schoolEducationPrograms", "Образовательные программы", [], []),
    ("schoolClasses", "Классы", [],
     [("year", "Учебный год", "schoolAcademicYears"), ("department", "Подразделение", "departments"),
      ("program", "Программа", "schoolEducationPrograms")]),
    ("schoolEnrollments", "Зачисления и переводы",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("person", "Ученик", "schoolPeople"), ("classGroup", "Класс", "schoolClasses")]),
    ("schoolEducationFormKinds", "Формы обучения", [("code", "Код", "input")], []),
    ("schoolEducationArrangements", "Периоды форм обучения",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("enrollment", "Период зачисления", "schoolEnrollments"), ("formKind", "Форма обучения", "schoolEducationFormKinds")]),
    ("schoolGraduationResults", "Выпуск",
     [("graduatedOn", "Дата выпуска", "dateOnly")],
     [("person", "Ученик", "schoolPeople"), ("program", "Программа", "schoolEducationPrograms")]),
    ("schoolPositions", "Должности", [], []),
    ("schoolEmploymentKinds", "Виды занятости", [("code", "Код", "input")], []),
    ("schoolEmploymentPeriods", "Трудовые периоды",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("person", "Сотрудник", "schoolPeople"), ("organization", "Работодатель", "schoolOrganizations"),
      ("employmentKind", "Вид занятости", "schoolEmploymentKinds")]),
    ("schoolAssignments", "Кадровые назначения",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("person", "Сотрудник", "schoolPeople"), ("position", "Должность", "schoolPositions"),
      ("department", "Подразделение", "departments"), ("employmentPeriod", "Трудовой период", "schoolEmploymentPeriods")]),
    ("schoolWorkloadFacts", "Периоды нагрузки",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly"),
      ("rate", "Доля ставки", "number"), ("minutesPerWeek", "Минут в неделю", "integer")],
     [("assignment", "Назначение", "schoolAssignments")]),
    ("schoolQualifications", "Квалификация сотрудников",
     [("awardedOn", "Дата получения", "dateOnly")], [("person", "Сотрудник", "schoolPeople")]),
    ("schoolProfessionalDevelopment", "Повышение квалификации",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly"), ("hours", "Часы", "integer")],
     [("person", "Сотрудник", "schoolPeople")]),
    ("schoolPreschoolGroups", "Дошкольные группы", [],
     [("year", "Учебный год", "schoolAcademicYears"), ("department", "Подразделение", "departments")]),
    ("schoolPreschoolEnrollments", "Зачисления воспитанников",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("person", "Воспитанник", "schoolPeople"), ("group", "Группа", "schoolPreschoolGroups")]),
    ("schoolReportPeriods", "Отчётные периоды",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")], []),
    ("schoolReportFormVersions", "Версии форм отчётности",
     [("formCode", "Код формы", "input"), ("formVersion", "Версия формы", "input"),
      ("catalogSha256", "SHA-256 каталога", "input")], []),
    ("schoolReportDrafts", "Черновики отчётов", [("definitionVersion", "Версия определения", "input")],
     [("period", "Период", "schoolReportPeriods"), ("scope", "Периметр", "schoolReportingScopes")]),
    ("schoolReportDraftFormLinks", "Ссылки черновиков на версии форм",
     [("draftId", "ID черновика", "integer"), ("formDefinitionId", "ID версии формы", "integer")], []),
    ("schoolOrganizationDepartments", "Подразделения юридических лиц",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("organization", "Юридическое лицо", "schoolOrganizations"), ("department", "Подразделение", "departments")]),
    ("schoolScopeDepartments", "Подразделения отчётных периметров",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("scope", "Периметр", "schoolReportingScopes"), ("department", "Подразделение", "departments")]),
    ("schoolScopeSites", "Площадки отчётных периметров",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("scope", "Периметр", "schoolReportingScopes"), ("site", "Площадка", "schoolSites")]),
    ("schoolLicenses", "Лицензии",
     [("number", "Номер", "input"), ("authority", "Выдавший орган", "input"),
      ("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("organization", "Юридическое лицо", "schoolOrganizations")]),
    ("schoolIdentifierSources", "Источники внешних идентификаторов", [("code", "Код источника", "input")], []),
    ("schoolPersonExternalIds", "Внешние идентификаторы людей",
     [("externalId", "Внешний ID", "input"), ("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("source", "Источник", "schoolIdentifierSources"), ("person", "Человек", "schoolPeople")]),
    ("schoolOrganizationExternalIds", "Внешние идентификаторы юридических лиц",
     [("externalId", "Внешний ID", "input"), ("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("source", "Источник", "schoolIdentifierSources"), ("organization", "Юридическое лицо", "schoolOrganizations")]),
    ("schoolSiteExternalIds", "Внешние идентификаторы площадок",
     [("externalId", "Внешний ID", "input"), ("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("source", "Источник", "schoolIdentifierSources"), ("site", "Площадка", "schoolSites")]),
    ("schoolSupportKinds", "Виды социальной поддержки", [("code", "Код", "input")], []),
    ("schoolMealKinds", "Виды обеспечения питанием", [("code", "Код", "input")], []),
    ("schoolEligibilityPeriods", "Периоды права на поддержку",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("person", "Человек", "schoolPeople"), ("supportKind", "Мера поддержки", "schoolSupportKinds"),
      ("department", "Подразделение", "departments")]),
    ("schoolMealCoveragePeriods", "Периоды обеспечения питанием",
     [("startsOn", "С", "dateOnly"), ("endsBefore", "По (исключая)", "dateOnly")],
     [("person", "Человек", "schoolPeople"), ("mealKind", "Вид питания", "schoolMealKinds"),
      ("department", "Подразделение", "departments")]),
]


def collection(name, title, scalars, relations):
    fields = [{"name": "title", "title": "ФИО" if name == "schoolPeople" else "Название",
               "interface": "input", "allowNull": False}]
    fields += [{"name": key, "title": label, "interface": interface} for key, label, interface in scalars]
    fields += [{"name": key, "title": label, "interface": "m2o", "target": target,
                "targetTitleField": "title", "onDelete": "RESTRICT"}
               for key, label, target in relations]
    if name in ("schoolRoleKinds", "schoolRelationKinds", "schoolEducationFormKinds", "schoolEmploymentKinds",
                "schoolSupportKinds", "schoolMealKinds"):
        code = next(field for field in fields if field["name"] == "code")
        code.update(allowNull=False, unique=True,
                    validators=[{"key": "r_school_code_required", "name": "required"}])
    if name == REPORT_FORMS:
        by_name = {field["name"]: field for field in fields}
        for key in ("title", "formCode", "formVersion"):
            by_name[key].update(allowNull=False, validators=[
                {"key": f"r_school_report_{key}_required", "name": "required"},
                {"key": f"r_school_report_{key}_nonblank", "name": "pattern", "args": {"regex": r"\S"}},
            ])
        # Joi treats null/empty as absent on optional native fields. A nonempty
        # SHA must match the entire string, including the exact end.
        by_name["catalogSha256"].update(allowNull=True, validators=[
            {"key": "r_school_report_catalog_sha", "name": "pattern",
             "args": {"regex": r"^[0-9a-f]{64}(?![\s\S])"}}
        ])
    if name == REPORT_SELECTIONS:
        # Deliberately scalar: a native association could resolve access
        # against the target (an already readable legacy draft).
        for field in fields[1:]:
            key = field["name"]
            field.update(type="bigInt", allowNull=False,
                         validation={"type": "string"},
                         validators=[
                             {"key": f"r_school_report_{key}_required", "name": "required"},
                             {"key": f"r_school_report_{key}_decimal", "name": "pattern",
                              "args": {"regex": r"^[1-9][0-9]{0,18}(?![\s\S])"}},
                         ],
                         uiSchema={"x-component-props": {"stringMode": True, "precision": 0, "min": "1"}})
    if name == "schoolWorkloadFacts":
        rate = next(field for field in fields if field["name"] == "rate")
        rate.update(type="decimal", precision=10, scale=4,
                    uiSchema={"x-component-props": {"step": "0.0001", "stringMode": True}},
                    validators=[{"key": "r_school_rate_min", "name": "min", "args": {"limit": 0}},
                                {"key": "r_school_rate_precision", "name": "precision", "args": {"limit": 4}}])
        minutes = next(field for field in fields if field["name"] == "minutesPerWeek")
        minutes.update(validators=[{"key": "r_school_minutes_min", "name": "min", "args": {"limit": 0}}])
    return {"name": name, "title": title, "template": "general", "titleField": "title", "fields": fields}


def verify_collection(definition, response):
    """Require the pinned native modeling API's explicit verification result."""
    failure = "Native modeling verification failed: " + definition["name"]
    if not isinstance(response, dict) or not isinstance(response.get("data"), dict):
        raise ValueError(failure)
    evidence = response["data"].get("verify")
    if (not isinstance(evidence, dict) or evidence.get("valid") is not True
            or evidence.get("issues") != [] or not isinstance(evidence.get("data"), dict)):
        raise ValueError(failure)
    actual = evidence["data"]
    if (actual.get("name") != definition["name"] or actual.get("template") != definition["template"]
            or not isinstance(actual.get("fields"), list)):
        raise ValueError(failure)
    fields = {}
    for item in actual["fields"]:
        if (not isinstance(item, dict) or not isinstance(item.get("name"), str)
                or not item["name"] or item["name"] in fields
                or not isinstance(item.get("type"), str) or not item["type"]):
            raise ValueError(failure)
        fields[item["name"]] = item
    if "id" not in fields:
        raise ValueError(failure)
    for field in definition["fields"]:
        item = fields.get(field["name"], {})
        if (item.get("interface") != field["interface"]
                or ("type" in field and item.get("type") != field["type"])):
            raise ValueError(failure)


def page(name, title, fields, portal):
    group = "Справочники" if name == SITES else "Школьные реестры"
    navigation = {"group": {"title": group, "icon": "FolderOpenOutlined"},
                  "item": {"title": title, "icon": "TableOutlined"}}
    if portal:
        navigation["portalUid"] = portal
    popup_labels = {"addNew": "Добавить запись", "view": "Карточка записи", "edit": "Редактировать запись"}
    return {
        "version": "1", "mode": "create", "navigation": navigation, "page": {"title": title},
        "defaults": {"collections": {name: {"popups": {
            key: {"name": label, "description": f"{title}. {label}."} for key, label in popup_labels.items()
        }}}},
        "tabs": [{"title": "Реестр", "blocks": [{"type": "table", "collection": name,
                 "fields": fields, "actions": ["filter", "refresh", "addNew"],
                 "recordActions": ["view", "edit"]}]}],
    }


class Api:
    def __init__(self, host, port, ca, login_file, *, synthetic=False, session=None):
        # Launch with verified local HTTPS in the LXC; use the same transport as readiness.
        spec = importlib.util.spec_from_file_location("api_readiness", Path(__file__).with_name("api-readiness.py"))
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        self.opener, self.base = api.client(host, port, ca)
        self.synthetic = synthetic
        if session is not None:
            if synthetic or host != "127.0.0.1" or port != 13000 or ca is not None:
                raise ValueError("Update session is limited to the native loopback API")
            self.token = require_root(session)
        else:
            username, password = ((os.environ["INIT_ROOT_USERNAME"], os.environ["INIT_ROOT_PASSWORD"])
                                  if synthetic else read_login(login_file))
            self.token = self.call("auth:signIn", {"account": username, "password": password})["data"]["token"]

    def call(self, action, values=None, **query):
        url = self.base + action
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {"X-Authenticator": "basic", "Accept": "application/json"}
        if hasattr(self, "token"):
            headers |= {"Authorization": "Bearer " + self.token, "X-Role": "root"}
        payload = None
        if values is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(values).encode()
        try:
            with self.opener.open(urllib.request.Request(url, payload, headers), timeout=45) as response:
                payload = response.read()
                return json.loads(payload) if payload else {}
        except urllib.error.HTTPError as exc:
            # CI contains only synthetic records. Never log login or real response payloads.
            detail = ""
            if self.synthetic and action in {"collections:apply", "flowSurfaces:applyBlueprint"}:
                content = exc.read(4096).decode(errors="replace")
                detail = f": {content}"
            raise ValueError(f"{action} returned HTTP {exc.code}{detail}") from None


READER_ROLE = "schoolCatalogReader"
SITES = "schoolSites"
SCOPE_NAME = "Опубликованные площадки"


def configure_reader(api, group_id, page_id):
    query = {"filterByTk": READER_ROLE}
    roles = api.call("roles:list", filter=json.dumps({"name": READER_ROLE}))["data"]
    if not roles:
        api.call("roles:create", {"name": READER_ROLE, "title": "Читатель справочника площадок",
                 "allowConfigure": False, "allowNewMenu": False, "default": False,
                 "strategy": {"actions": []}, "snippets": ["!ui.*", "!pm", "!pm.*", "!app"]})
    scopes_resource = "dataSources/main/rolesResourcesScopes"
    scopes = api.call(scopes_resource + ":list", filter=json.dumps({"name": SCOPE_NAME, "resourceName": SITES}))["data"]
    if not scopes:
        scope = api.call(scopes_resource + ":create", {
            "name": SCOPE_NAME, "resourceName": SITES, "scope": {"published": {"$eq": True}},
        })["data"]
    else:
        scope = scopes[0]
    api.call("roles:applyDataPermissions", {"dataSourceKey": "main", "resources": [{
        "name": SITES, "usingActionsConfig": True,
        "actions": [{"name": "view", "fields": ["id", "title"], "scopeId": scope["id"]}],
    }]}, **query)
    api.call(f"roles/{READER_ROLE}/desktopRoutes:set", [group_id, page_id])


def configure_report_defaults(api, resource=REPORT_FORMS):
    """Deny the new data resource under built-in generic actions by default."""
    if resource not in (REPORT_FORMS, REPORT_SELECTIONS):
        raise ValueError("Unexpected protected REPORT resource")
    params = {
        "filter": json.dumps({"name": resource, "dataSourceKey": "main"}),
        "appends": "actions", "pageSize": 2,
    }

    def lookup(role):
        response = api.call(f"roles/{role}/resources:list", **params)
        result = response.get("data") if isinstance(response, dict) else None
        if (not isinstance(result, list) or len(result) > 1 or
                any(not isinstance(row, dict) or row.get("name") != resource
                    or row.get("dataSourceKey") != "main"
                    or not isinstance(row.get("usingActionsConfig"), bool)
                    or not isinstance(row.get("actions"), list) for row in result)):
            raise ValueError("Unexpected native REPORT resource permissions: " + role)
        return result

    for role in REPORT_DEFAULT_ROLES:
        if lookup(role):
            # Do not silently replace owner-configured permissions on reapply.
            continue
        api.call("roles:applyDataPermissions", {"dataSourceKey": "main", "resources": [{
            "name": resource, "usingActionsConfig": True, "actions": [],
        }]}, filterByTk=role)
        rows = lookup(role)
        if len(rows) != 1 or rows[0]["usingActionsConfig"] is not True or rows[0]["actions"]:
            raise ValueError("Native REPORT default permissions were not saved: " + role)


def configure(api):
    for entry in REGISTRIES:
        print(f"Штатная коллекция: {entry[1]}", flush=True)
        definition = collection(*entry)
        verify_collection(definition, api.call("collections:apply", definition))
        if entry[0] in (REPORT_FORMS, REPORT_SELECTIONS):
            configure_report_defaults(api, entry[0])
    targets = api.call("flowSurfaces:listNavigationTargets", {})
    catalog = targets.get("data", targets)
    if catalog["capabilities"]["multiPortal"]:
        raise ValueError("School registry bootstrap expects the default desktop layout")
    def routes():
        return api.call("desktopRoutes:list", pageSize=200, tree="false")["data"]
    existing = {row.get("title") for row in routes() if row.get("parentId") is not None}
    for name, title, scalars, _ in REGISTRIES:
        if title in existing:
            continue
        print(f"Штатная страница: {title}", flush=True)
        fields = ["title", *[field[0] for field in scalars]]
        api.call("flowSurfaces:applyBlueprint", page(name, title, fields, None))
    rows = routes()
    group = next(row for row in rows if row.get("title") == "Справочники" and row.get("type") == "group")
    sites = next(row for row in rows if row.get("title") == "Корпуса и площадки" and str(row.get("parentId")) == str(group["id"]))
    configure_reader(api, group["id"], sites["id"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--ca", type=Path, default=Path("/etc/otkrytie/tls.crt"))
    parser.add_argument("--local-http", action="store_true")
    parser.add_argument("--synthetic-ci", action="store_true")
    auth = parser.add_mutually_exclusive_group()
    auth.add_argument("--initial-login", type=Path)
    auth.add_argument("--session-stdin", action="store_true")
    params = parser.parse_args()
    if params.synthetic_ci and (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != ("true", "github-hosted"):
        parser.error("Synthetic mode is available only on a disposable GitHub runner")
    if params.local_http and params.host != "127.0.0.1":
        parser.error("Plain HTTP is limited to the loopback interface")
    if params.session_stdin and (params.synthetic_ci or not params.local_http or params.host != "127.0.0.1" or params.port != 13000):
        parser.error("Update session requires native loopback HTTP on port 13000")
    try:
        session = read_session(sys.stdin.buffer) if params.session_stdin else None
        configure(Api(params.host, params.port, None if params.local_http else params.ca,
                      params.initial_login or Path("/etc/otkrytie/initial-login.txt"),
                      synthetic=params.synthetic_ci, session=session))
    except (ValueError, OSError, KeyError, StopIteration) as exc:
        sys.exit(f"Инициализация школьных реестров: {exc}")


if __name__ == "__main__":
    main()
