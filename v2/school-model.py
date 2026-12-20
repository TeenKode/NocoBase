"""Bootstrap the school registries with the native NocoBase modeling API."""
import argparse
import importlib.util
import os
import json
import math
from pathlib import Path
import re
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

READER_ROLE = "schoolCatalogReader"
SITES = "schoolSites"
SCOPE_NAME = "Опубликованные площадки"
CATALOG_GROUP = "Справочники"
CATALOG_TITLE = "Корпуса и площадки"
CATALOG_TAB = "Реестр"
DESKTOP_LAYOUT = "admin-layout-model"
ROUTE_PAGE_SIZE = 200
ROUTE_RESPONSE_LIMIT = 2 * 1024 * 1024
CATALOG_ACTIONS = frozenset({"flowSurfaces:listNavigationTargets", "uiLayouts:get",
                             "desktopRoutes:list", "flowSurfaces:get", "flowSurfaces:applyBlueprint"})

# Keep the registry literal: the signed migration preflight reads it via AST.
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
    group = CATALOG_GROUP if name == SITES else "Школьные реестры"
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
        "tabs": [{"title": CATALOG_TAB, "blocks": [{"type": "table", "collection": name,
                 "fields": fields, "actions": ["filter", "refresh", "addNew"],
                 "recordActions": ["view", "edit"]}]}],
    }


def catalog_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError("not JSON")

    def finite_float(text):
        value = float(text)
        if not math.isfinite(value):
            raise ValueError("unbounded number")
        return value

    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant, parse_float=finite_float)
    except (ValueError, RecursionError):
        raise ValueError("Некорректный ответ о маршрутах справочника") from None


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
                if action in CATALOG_ACTIONS:
                    payload = response.read(ROUTE_RESPONSE_LIMIT + 1)
                    if len(payload) > ROUTE_RESPONSE_LIMIT:
                        raise ValueError("Ответ о маршрутах справочника превышает лимит")
                    return catalog_json(payload) if payload else {}
                payload = response.read()
                return json.loads(payload) if payload else {}
        except urllib.error.HTTPError as exc:
            # CI contains only synthetic records. Never log login or real response payloads.
            detail = ""
            if self.synthetic and action in {"collections:apply", "flowSurfaces:applyBlueprint"}:
                content = exc.read(4096).decode(errors="replace")
                detail = f": {content}"
            raise ValueError(f"{action} returned HTTP {exc.code}{detail}") from None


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


def at(value, *keys):
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def route_id(value):
    if type(value) is int and 0 < value < 2**53:
        return str(value)
    if (type(value) is str and re.fullmatch(r"[1-9][0-9]{0,18}", value)
            and int(value) <= 2**63 - 1):
        return value
    raise ValueError("Недостоверный ID маршрута рабочего стола")


def route_uid(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9]{11}", value):
        raise ValueError("Недостоверный UID модели справочника")
    return value


def verify_desktop_scope(api):
    message = "Не подтверждён штатный рабочий стол для справочника площадок"
    data = at(api.call("flowSurfaces:listNavigationTargets", {}), "data")
    targets = at(data, "targets")
    if (at(data, "version") != "1" or at(data, "capabilities", "multiPortal") is not False
            or not isinstance(targets, list) or not 0 < len(targets) < ROUTE_PAGE_SIZE):
        raise ValueError(message)
    layouts = {}
    for item in targets:
        uid = at(item, "uid")
        if (at(item, "kind") != "layout" or not isinstance(uid, str) or not 0 < len(uid) <= 128
                or at(item, "layoutUid") != uid or uid in layouts
                or (uid != DESKTOP_LAYOUT and (item.get("default") is not None
                    or item.get("routeName") == "admin" or item.get("routePath") == "/admin"))):
            raise ValueError(message)
        layouts[uid] = item
    desktop = layouts.get(DESKTOP_LAYOUT, {})
    settings = {"uid": DESKTOP_LAYOUT, "layoutType": "desktop", "routeName": "admin", "routePath": "/admin"}
    if (any(desktop.get(key) != value for key, value in settings.items())
            or desktop.get("default") is not True or desktop.get("authCheck") is not True):
        raise ValueError(message)

    # Stock flowSurfaces supplies a default navigation fallback even if the
    # layout record is missing. Verify the actual persisted layout as well.
    stored = at(api.call("uiLayouts:get", filterByTk=DESKTOP_LAYOUT), "data")
    if (any(at(stored, key) != value for key, value in settings.items())
            or at(stored, "enabled") is not True or at(stored, "authCheck") is not True):
        raise ValueError(message)


def desktop_routes(api):
    payload = api.call("desktopRoutes:list", page=1, pageSize=ROUTE_PAGE_SIZE,
                       tree="false", appends="uiLayouts")
    rows, meta = at(payload, "data"), at(payload, "meta")
    meta_keys = {"page", "pageSize", "count", "totalPage"}
    if (not isinstance(rows, list) or not isinstance(meta, dict) or set(meta) != meta_keys
            or any(type(meta[key]) is not int for key in meta_keys)
            or meta["page"] != 1 or meta["pageSize"] != ROUTE_PAGE_SIZE
            or meta["count"] != len(rows) or len(rows) >= ROUTE_PAGE_SIZE
            or meta["totalPage"] != (1 if rows else 0)):
        raise ValueError("Неполная опись маршрутов рабочего стола")
    routes = {}
    for row in rows:
        if (not isinstance(row, dict) or "children" in row or "parentId" not in row or "title" not in row
                or (row["title"] is not None and not isinstance(row["title"], str))):
            raise ValueError("Ожидалась плоская опись маршрутов рабочего стола")
        key = route_id(row.get("id"))
        if row["parentId"] is not None:
            route_id(row["parentId"])
        if key in routes:
            raise ValueError("Неоднозначный ID маршрута рабочего стола")
        routes[key] = row
    return routes


def exact_route(observed, route):
    return (route_id(at(observed, "id")) == route_id(route["id"])
            and route_id(at(observed, "parentId")) == route_id(route["parentId"])
            and all(at(observed, key) == route[key] for key in ("title", "type", "schemaUid"))
            and all(key in observed and observed[key] is route[key] for key in ("hidden", "hideInMenu")))


def visible_menu(row):
    return (row.get("hideInMenu") is False and "hidden" in row
            and (row["hidden"] is None or row["hidden"] is False))


def one_model(parent, name, *uses):
    slot = at(parent, "subModels", name)
    if isinstance(slot, list) and len(slot) == 1:
        slot = slot[0]
    if at(slot, "use") not in uses:
        raise ValueError("Не подтверждена сохранённая модель справочника площадок")
    route_uid(at(slot, "uid"))
    return slot


def catalog_slot(api, routes):
    groups = [row for row in routes.values() if row["title"] == CATALOG_GROUP]
    pages = [row for row in routes.values() if row["title"] == CATALOG_TITLE]
    if not groups and not pages:
        return None
    occupied = "Зарезервированное место справочника площадок занято или неполно"
    if len(groups) != 1 or len(pages) != 1:
        raise ValueError(occupied)
    group, page_row = groups[0], pages[0]
    group_id, page_id = route_id(group["id"]), route_id(page_row["id"])
    if (group["parentId"] is not None or group.get("type") != "group" or not visible_menu(group)
            or page_row.get("type") != "flowPage" or not visible_menu(page_row)
            or page_row["parentId"] is None
            or route_id(page_row["parentId"]) != group_id):
        raise ValueError(occupied)

    def children(parent):
        return [row for row in routes.values() if row["parentId"] is not None
                and route_id(row["parentId"]) == parent]

    # The stock roles.desktopRoutes:set expands both IDs to their children.
    # A sibling or a second tab must not acquire visibility by association.
    tabs = children(page_id)
    if (children(group_id) != [page_row] or len(tabs) != 1
            or tabs[0].get("type") != "tabs" or tabs[0]["title"] != CATALOG_TAB):
        raise ValueError(occupied)
    tab = tabs[0]
    tab_id = route_id(tab["id"])
    if (children(tab_id) or any(key not in tab or (tab[key] is not None and type(tab[key]) is not bool)
                                for key in ("hidden", "hideInMenu"))):
        raise ValueError(occupied)
    for row in (group, page_row, tab):
        membership = row.get("uiLayouts")
        if (not isinstance(membership, list) or len(membership) != 1
                or at(membership[0], "uid") != DESKTOP_LAYOUT):
            raise ValueError(occupied)
    group_schema = route_uid(group.get("schemaUid"))
    schema, tab_schema = route_uid(page_row.get("schemaUid")), route_uid(tab.get("schemaUid"))
    for key in (group_schema, schema, tab_schema):
        if sum(row.get("schemaUid") == key for row in routes.values()) != 1:
            raise ValueError(occupied)
    surface = at(api.call("flowSurfaces:get", pageSchemaUid=schema), "data")
    message = "Не подтверждена сохранённая модель справочника площадок"
    target, tree, saved = at(surface, "target"), at(surface, "tree"), at(surface, "pageRoute")
    if (at(target, "locator") != {"pageSchemaUid": schema} or at(target, "kind") != "page"
            or at(tree, "use") != "RootPageModel" or at(tree, "uid") != at(target, "uid")
            or not exact_route(saved, page_row)):
        raise ValueError(message)
    page_uid = route_uid(at(tree, "uid"))
    saved_tabs = at(saved, "children")
    if (not isinstance(saved_tabs, list) or len(saved_tabs) != 1
            or not exact_route(saved_tabs[0], tab)):
        raise ValueError(message)
    saved_tab = one_model(tree, "tabs", "RootPageTabModel", "RouteModel")
    grid = one_model(saved_tab, "grid", "BlockGridModel")
    table = one_model(grid, "items", "TableBlockModel")
    resource = at(table, "stepParams", "resourceSettings", "init")
    if (saved_tab["uid"] != tab_schema or len({page_uid, tab_schema, grid["uid"], table["uid"]}) != 4
            or at(resource, "dataSourceKey") != "main" or at(resource, "collectionName") != SITES):
        raise ValueError(message)
    return {"ids": [group_id, page_id, tab_id], "schema": schema, "pageUid": page_uid, "surface": surface}


def catalog_snapshot(api):
    verify_desktop_scope(api)
    routes = desktop_routes(api)
    return routes, catalog_slot(api, routes)


def identical(left, right):
    # JSON integers and booleans are distinct (ordinary Python equality
    # would allow True == 1 while checking a supposedly unchanged snapshot).
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def preserved_routes(before, after):
    return (before.keys() <= after.keys()
            and all(identical(row, after[key]) for key, row in before.items()))


def configure(api):
    initial = catalog_snapshot(api)
    initial_routes, initial_slot = initial
    existing = {row["title"] for row in initial_routes.values() if row["parentId"] is not None}
    missing_pages = [entry for entry in REGISTRIES if entry[0] != SITES and entry[1] not in existing]
    # Each ordinary blueprint can add a page and its tab. Allow one shared
    # "Школьные реестры" group even if the stock compiler may reuse it.
    additions = (3 if initial_slot is None else 0) + 2 * len(missing_pages) + bool(missing_pages)
    if len(initial_routes) + additions >= ROUTE_PAGE_SIZE:
        raise ValueError("Опись маршрутов не оставляет места для проверки запланированных страниц")
    for entry in REGISTRIES:
        print(f"Штатная коллекция: {entry[1]}", flush=True)
        definition = collection(*entry)
        verify_collection(definition, api.call("collections:apply", definition))
        if entry[0] in (REPORT_FORMS, REPORT_SELECTIONS):
            configure_report_defaults(api, entry[0])

    routes, slot = catalog_snapshot(api)
    if not identical((routes, slot), initial):
        raise ValueError("Состояние маршрутов справочника изменилось; повтор не выполнен")
    if slot is None:
        name, title, scalars, _ = next(entry for entry in REGISTRIES if entry[0] == SITES)
        print(f"Штатная страница: {title}", flush=True)
        result = at(api.call("flowSurfaces:applyBlueprint", page(name, title,
                    ["title", *[field[0] for field in scalars]], None)), "data")
        if at(result, "mode") != "create" or at(result, "version") != "1":
            raise ValueError("Создание справочника не подтверждено; повтор не выполнен")
        schema = route_uid(at(result, "target", "pageSchemaUid"))
        page_uid = route_uid(at(result, "target", "pageUid"))
        if at(result, "surface", "target") != {"kind": "page", "uid": page_uid,
                                               "locator": {"pageSchemaUid": schema}}:
            raise ValueError("Создание справочника не подтверждено; повтор не выполнен")
        added, slot = catalog_snapshot(api)
        if (slot is None or slot["schema"] != schema or slot["pageUid"] != page_uid
                or not preserved_routes(routes, added)
                or added.keys() - routes.keys() != set(slot["ids"])):
            raise ValueError("Созданный справочник не подтверждён повторным чтением; повтор не выполнен")
        routes = added

    for name, title, scalars, _ in missing_pages:
        print(f"Штатная страница: {title}", flush=True)
        fields = ["title", *[field[0] for field in scalars]]
        api.call("flowSurfaces:applyBlueprint", page(name, title, fields, None))
    final_routes, final_slot = catalog_snapshot(api)
    if not identical(slot, final_slot) or not preserved_routes(routes, final_routes):
        raise ValueError("Сохранённый справочник изменился; права читателя не привязаны")
    group_id, page_id, _ = slot["ids"]
    configure_reader(api, final_routes[group_id]["id"], final_routes[page_id]["id"])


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
