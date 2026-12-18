"""Stock selected-site visibility; only the existing disposable native HTTPS smoke."""
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request


BASE = 'https://127.0.0.1:18443/api/'
SITES = 'schoolSites'
READER = 'schoolCatalogReader'
CATALOG_TITLE = 'Корпуса и площадки'
PAGE_PREFIX = 'Площадки: синтетическая проверка CI '
TAB = 'Только стенд CI'
TITLE = 'Вымышленная площадка отбора'
CONFIRM = {
    'enable': True,
    'title': 'Показать выбранные площадки?',
    'content': 'Только выбранные вымышленные записи внутреннего справочника.',
}
INVERSE_CONFIRM = {
    'enable': True,
    'title': 'Скрыть выбранные площадки?',
    'content': 'Вернуть прежнюю видимость только выбранных вымышленных записей.',
}
BUTTONS = {True: 'Показать выбранные в справочнике', False: 'Скрыть выбранные из справочника'}
CONFIRMS = {True: CONFIRM, False: INVERSE_CONFIRM}
# The two neighbours ending in 0 and 1 would collapse to the same JS Number.
SELECTED = ('9007199254751200', '9007199254751203')
DECOY = '9007199254751201'
CODES = dict(zip((*SELECTED, DECOY), ('ci-select-a', 'ci-select-b', 'ci-select-decoy'), strict=True))
READER_FIELDS = {'id', 'title', 'createdAt', 'updatedAt', 'createdById'}
UPDATE_AUDIT = {'updatedAt', 'updatedById'}
STANDARD_AUTO_MENUS = {'admin', 'member'}
SIZE = 200


def require(condition, reason):
    if not condition:
        raise ValueError('Native site selection: ' + reason)


def exact(left, right):
    # JSON false and 0 must not compare equal in fixture evidence.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def at(value, *path):
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    return value


def identity(value):
    require(type(value) in (str, int), 'missing record identity')
    key = str(value)
    require(re.fullmatch(r'[1-9][0-9]{0,18}', key) and int(key) <= 2**63 - 1
            and (type(value) is str or value < 2**53), 'invalid or rounded record identity')
    return key


def uid(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-z0-9]{11}', value), 'invalid surface identity')
    return value


def index(rows, field='id'):
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), 'unobserved row inventory')
    if field == 'name':
        require(all(isinstance(row.get(field), str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', row[field])
                    for row in rows), 'unexpected fixture role identity')
        saved = {row[field]: row for row in rows}
    else:
        saved = {identity(row.get(field)): row for row in rows}
    require(len(saved) == len(rows), 'duplicate inventory identity')
    return saved


def complete(native, resource, token, role, **query):
    # A truncated inventory cannot prove that create will not overwrite.
    payload = native.call(resource + ':list', token=token, role=role, with_payload=True,
                          query={'page': 1, 'pageSize': SIZE, **query})
    rows, meta = at(payload, 'data'), at(payload, 'meta')
    require(isinstance(rows, list) and isinstance(meta, dict)
            and all(type(meta.get(k)) is int for k in ('page', 'pageSize', 'count', 'totalPage'))
            and meta['page'] == 1 and meta['pageSize'] == SIZE
            and meta['count'] == len(rows) < SIZE and meta['totalPage'] == (1 if rows else 0),
            'incomplete reversible fixture inventory')
    return rows


def blueprint(title):
    return {
        'version': '1', 'mode': 'create',
        'navigation': {'item': {'title': title, 'hideInMenu': True}},
        'page': {'title': title, 'enableTabs': False},
        'tabs': [{'title': TAB, 'blocks': [{
            'type': 'table', 'collection': SITES, 'fields': ['title', 'published'],
            'settings': {'enableRowSelection': True},
            'actions': [{'key': 'showSelectedSites' if flag else 'hideSelectedSites', 'type': 'bulkUpdate', 'settings': {
                'title': BUTTONS[flag], 'confirm': dict(CONFIRMS[flag]),
                'updateMode': 'selected', 'assignValues': {'published': flag},
            }} for flag in (True, False)],
        }]}],
    }


def unique_model(parent, slot, use, *, sole=False):
    children = at(parent, 'subModels', slot)
    if isinstance(children, dict):
        children = [children]
    require(isinstance(children, list) and all(isinstance(c, dict) for c in children)
            and (not sole or len(children) == 1), 'unexpected stock model location')
    allowed = use if isinstance(use, tuple) else (use,)
    matches = [c for c in children if c.get('use') in allowed]
    require(len(matches) == 1, 'missing or duplicate expected stock model')
    uid(matches[0].get('uid'))
    return matches[0]


def saved_settings(surface, schema_uid, page_uid, tab_uid):
    tree = at(surface, 'tree')
    require(at(surface, 'target', 'locator', 'pageSchemaUid') == schema_uid
            and at(surface, 'target', 'kind') == 'page' and at(tree, 'uid') == page_uid
            and at(tree, 'use') == 'RootPageModel', 'native surface did not resolve to the created page')
    # Pinned route-sync can preserve a stock RouteModel anchor installed
    # by desktopRoutes.afterCreate instead of the synthesized tab model.
    tab = unique_model(tree, 'tabs', ('RootPageTabModel', 'RouteModel'), sole=True)
    require(tab['uid'] == tab_uid, 'native tab is not bound to the created page')
    grid = unique_model(tab, 'grid', 'BlockGridModel', sole=True)
    table = unique_model(grid, 'items', 'TableBlockModel', sole=True)
    resource = at(table, 'stepParams', 'resourceSettings', 'init')
    require(at(resource, 'dataSourceKey') == 'main' and at(resource, 'collectionName') == SITES
            and at(table, 'stepParams', 'tableSettings', 'enableRowSelection', 'enableRowSelection') is True,
            'missing exact native table resource or row selection')
    items = at(table, 'subModels', 'actions')
    require(isinstance(items, list) and all(isinstance(item, dict) for item in items),
            'missing stock actions')
    actions = [item for item in items if item.get('use') == 'BulkUpdateActionModel']
    require(len(actions) == 2 and len({uid(item.get('uid')) for item in actions}) == 2,
            'missing or duplicate stock bulk action')
    for flag in (True, False):
        matching = [item for item in actions if exact(at(item, 'stepParams', 'assignSettings', 'assignFieldValues',
                                                         'assignedValues'), {'published': flag})]
        require(len(matching) == 1, 'missing or duplicate native literal')
        params = matching[0]['stepParams']
        require(exact(at(params, 'assignSettings', 'updateMode'), {'value': 'selected'})
                and exact(at(params, 'assignSettings', 'confirm'), CONFIRMS[flag])
                and exact(at(params, 'apply', 'apply', 'assignedValues'), {'published': flag}),
                'native bulk update did not save selected-only confirmation and literal assignment')


def new_route_ids(before, after, title, schema):
    require(before.keys() <= after.keys() and all(exact(after[k], row) for k, row in before.items()),
            'existing route changed')
    added = {key: after[key] for key in after.keys() - before.keys()}
    pages = [key for key, row in added.items() if row.get('type') == 'flowPage']
    tabs = [key for key, row in added.items() if row.get('type') == 'tabs']
    require(len(added) == 2 and len(pages) == len(tabs) == 1, 'unexpected new route inventory')
    page, tab = added[pages[0]], added[tabs[0]]
    tab_uid = uid(tab.get('schemaUid'))
    old_uids = {row.get(field) for row in before.values() for field in ('schemaUid', 'menuSchemaUid')}
    require(page.get('title') == title and page.get('schemaUid') == schema and page.get('parentId') is None
            and page.get('hideInMenu') is True and page.get('enableTabs') is False
            and tab.get('title') == TAB and identity(tab.get('parentId')) == pages[0] and tab.get('hidden') is True
            and len({tab_uid, schema, uid(page.get('menuSchemaUid'))}) == 3
            and not ({schema, tab_uid, page['menuSchemaUid']} & old_uids), 'unverified private page or tab identity')
    return set(added), tab_uid


def role_state(native, root):
    roles = index(complete(native, 'roles', root, 'root', showAnonymous='true'), 'name')
    reader = roles.get(READER, {})
    require(reader.get('allowNewMenu') is False and reader.get('allowConfigure') is False
            and all(row.get('allowNewMenu') is not True or name in STANDARD_AUTO_MENUS for name, row in roles.items()),
            'unexpected stock or reader role policy')
    links = {name: set(index(complete(native, f'roles/{name}/desktopRoutes', root, 'root', tree='false')))
             for name in roles}
    acl = complete(native, f'roles/{READER}/resources', root, 'root', appends='actions')
    require(bool(links[READER]) and len(acl) == 1 and at(acl[0], 'name') == SITES
            and at(acl[0], 'dataSourceKey') == 'main' and at(acl[0], 'usingActionsConfig') is True,
            'missing existing catalog-reader bindings')
    scopes = complete(native, 'dataSources/main/rolesResourcesScopes', root, 'root',
                      filter=json.dumps({'name': 'Опубликованные площадки', 'resourceName': SITES}))
    require(len(scopes) == 1 and exact(at(scopes[0], 'scope'), {'published': {'$eq': True}}),
            'existing catalog-reader scope unavailable')
    actions = acl[0].get('actions')
    require(isinstance(actions, list) and len(actions) == 1 and at(actions[0], 'name') == 'view'
            and exact(at(actions[0], 'fields'), ['id', 'title'])
            and identity(at(actions[0], 'scopeId')) == identity(at(scopes[0], 'id')),
            'missing exact pre-existing scoped reader permission')
    return roles, links, acl, scopes


def preserve_roles(before, after, added):
    roles, links, acl, scopes = before
    require(exact(after[0], roles) and exact(after[2], acl) and exact(after[3], scopes),
            'existing role settings, reader resource or scope changed')
    require(links.keys() == after[1].keys(), 'role binding inventory changed')
    for name, prior in links.items():
        actual = after[1][name]
        additions = actual - prior
        require(prior <= actual and additions <= added
                and (not additions or name in STANDARD_AUTO_MENUS and roles[name].get('allowNewMenu') is True),
                'stock new-route binding changed an existing permission')


def observe_reader(native, reader, rows, visible):
    actual = index(complete(native, SITES, reader, READER))
    require(actual.keys() == visible and all(row.keys() <= READER_FIELDS
            and row.get('title') == rows[key]['title'] for key, row in actual.items()),
            'catalog reader visibility or field projection differs')


def compare_sites(before, after, *, selected=None):
    def stable(row):
        return {field: value for field, value in row.items() if field not in UPDATE_AUDIT}
    require(before.keys() == after.keys(), 'site inventory changed')
    for key, old in before.items():
        new = after[key]
        if selected is None or key not in SELECTED:
            require(exact(new, old), 'untouched site changed')
            continue
        require(exact(stable(new), stable(old) | {'published': selected}), 'selected site or its other properties differ')


def selected_request(token, role, published):
    require(type(published) is bool and role in ('root', READER, None)
            and ((role is None and token is None) or
                 (role is not None and isinstance(token, str) and bool(token))), 'unexpected selected request')
    # Exact stock BulkUpdateActionModel selected branch via APIClient:
    # filter is JSON in the query; only the values become the JSON body.
    # Neither the UI all branch nor forceUpdate is called.
    scope = json.dumps({'$and': [{'id': {'$in': list(SELECTED)}}]}, separators=(',', ':'))
    headers = {'X-Data-Source': 'main', 'X-Authenticator': 'basic',
               'Accept': 'application/json', 'Content-Type': 'application/json'}
    if role is not None:
        headers |= {'X-Role': role, 'Authorization': 'Bearer ' + token}
    payload = json.dumps({'published': published}, separators=(',', ':')).encode('ascii')
    return urllib.request.Request(BASE + SITES + ':update?' + urllib.parse.urlencode({'filter': scope}),
                                  data=payload, headers=headers, method='POST')


def private_json(raw):
    def unique(pairs):
        parsed = dict(pairs)
        require(len(parsed) == len(pairs), 'duplicate key in private update response')
        return parsed
    try:
        require(0 < len(raw) <= 65536, 'unbounded native update response')
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError('Native site selection: unreadable private update response') from None


def stock_update(opener, token, role, published):
    request = selected_request(token, role, published)
    try:
        try:
            response = opener.open(request, timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status, raw = response.code, response.read(65537)
            require(response.geturl() == request.full_url and not response.headers.get('Content-Disposition')
                    and response.headers.get_content_type() == 'application/json', 'unexpected native update response')
    except OSError:
        raise ValueError('Native site selection: selected update response not observed; no retry') from None
    payload = private_json(raw)
    if role != 'root':
        errors = at(payload, 'errors')
        require(status in (401, 403) and isinstance(payload, dict) and payload.keys() == {'errors'}
                and isinstance(errors, list) and len(errors) == 1 and isinstance(errors[0], dict)
                and errors[0].keys() <= {'message', 'code', 'title'}
                and type(errors[0].get('message')) is str
                and all(type(v) in (str, int) for v in errors[0].values()), 'missing ordinary native ACL refusal')
        return
    require(status == 200 and isinstance(payload, dict) and payload.keys() == {'data'},
            'selected native update did not acknowledge; no retry')
    rows = index(payload['data'])
    require(rows.keys() == set(SELECTED) and all(row.get('published') is published for row in rows.values()),
            'selected native update acknowledged a different record set; no retry')


def exercise(native, root, reader, public, private, *, browser=None):
    require((os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'),
             os.environ.get('OTKRYTIE_TEST_VERIFY_HTTPS')) == ('true', 'github-hosted', '1')
            and native.BASE == BASE and bool(native.CA), 'not the owned native HTTPS smoke')

    def root_rows(resource, **query):
        return index(complete(native, resource, root, 'root', **query))

    def root_call(action, **kwargs):
        return native.call(action, token=root, role='root', **kwargs)

    grant = native.call('roles:check', token=reader, role=READER)
    require(at(grant, 'role') == READER and at(grant, 'allowAll') is False and at(grant, 'allowConfigure') is False,
            'catalog reader is not the ordinary existing role')
    roles = role_state(native, root)
    routes = root_rows('desktopRoutes', tree='false')
    catalogs = [row for row in routes.values() if row.get('type') == 'flowPage' and row.get('title') == CATALOG_TITLE]
    require(len(catalogs) == 1 and identity(catalogs[0].get('id')) in roles[1][READER],
            'existing catalog page binding unavailable')
    original_uid = uid(catalogs[0].get('schemaUid'))
    def get_surface(anchor):
        return root_call('flowSurfaces:get', query={'pageSchemaUid': anchor})

    original = get_surface(original_uid)
    require(bool(at(original, 'tree', 'uid')), 'existing catalog model unavailable')
    title = PAGE_PREFIX + secrets.token_hex(8)
    require(all(row.get('title') != title for row in routes.values()), 'synthetic route title already exists')

    sites = root_rows(SITES)
    visible = {identity(public['id'])}
    hidden = identity(private['id'])
    require(visible | {hidden} <= sites.keys() and sites[hidden]['published'] is False
            and all(row.get('published') is (key in visible) for key, row in sites.items())
            and not (sites.keys() & CODES.keys())
            and all(row.get('code') not in CODES.values() for row in sites.values()), 'unexpected initial site inventory')
    observe_reader(native, reader, sites, visible)

    # One native create only, without targeting an existing page or retrying.
    created = root_call('flowSurfaces:applyBlueprint', values=blueprint(title))
    require(at(created, 'mode') == 'create' and at(created, 'version') == '1',
            'blueprint was not an isolated creation; no retry')
    schema, page = uid(at(created, 'target', 'pageSchemaUid')), uid(at(created, 'target', 'pageUid'))
    added, tab = new_route_ids(routes, root_rows('desktopRoutes', tree='false'), title, schema)
    new_surface = get_surface(schema)
    saved_settings(new_surface, schema, page, tab)
    require(exact(get_surface(original_uid), original), 'existing catalog model changed')
    preserve_roles(roles, role_state(native, root), added)
    compare_sites(sites, root_rows(SITES))

    links = [row for row in sites.values() if row.get('organizationId') and row.get('departmentId')]
    require(len(links) == 1, 'expected prior organization and department link control')
    parent_links = {field: identity(links[0][field]) for field in ('organizationId', 'departmentId')}
    for key, code in CODES.items():
        created = root_call(SITES + ':create', values={'id': key, 'title': TITLE, 'code': code,
                                                     'published': False, **parent_links}, expected=(200, 201))
        require(identity(at(created, 'id')) == key, 'stock creation did not retain exact test ID; no retry')
    before = root_rows(SITES)
    compare_sites(sites, {k: v for k, v in before.items() if k not in CODES})
    require(before.keys() == sites.keys() | CODES.keys(), 'unexpected pre-update site inventory')
    for key, code in CODES.items():
        row = before[key]
        require(row.get('title') == TITLE and row.get('code') == code and row.get('published') is False
                and all(identity(row.get(field)) == value for field, value in parent_links.items()),
                'test site did not retain its exact starting state')
    observe_reader(native, reader, before, visible)
    for token, role in ((reader, READER), (None, None)):
        stock_update(native.opener, token, role, True)
        compare_sites(before, root_rows(SITES))
        observe_reader(native, reader, before, visible)

    stock_update(native.opener, root, 'root', True)
    shown = root_rows(SITES)
    compare_sites(before, shown, selected=True)
    observe_reader(native, reader, shown, visible | set(SELECTED))
    # Deny an otherwise valid write even when those exact records are
    # already visible to this ordinary reader, not just on hidden rows.
    stock_update(native.opener, reader, READER, False)
    compare_sites(shown, root_rows(SITES))
    observe_reader(native, reader, shown, visible | set(SELECTED))

    # Explicit inverse only after confirmed two-row consequence, not a retry,
    # retry-in-finally, timestamp rollback, or an atomic two-request promise.
    stock_update(native.opener, root, 'root', False)
    restored = root_rows(SITES)
    compare_sites(before, restored, selected=False)
    observe_reader(native, reader, restored, visible)
    if browser is not None:
        # Separate fresh Chromium profiles. An uncertain gesture terminates the
        # test: no retries, no compensating writes in finally, no API substitute.
        # Each next gesture is admitted only after independent full readback.
        flags = visible | set(SELECTED)
        for mode in ('cancel', 'show', 'hide'):
            browser(mode, schema)
            current = root_rows(SITES)
            if mode == 'cancel':
                compare_sites(restored, current)
                observe_reader(native, reader, current, visible)
            else:
                compare_sites(restored, current, selected=mode == 'show')
                observe_reader(native, reader, current, flags if mode == 'show' else visible)
            if mode == 'show':
                # Visible to the scoped reader is not permission to write.
                # Also recheck guest and scoped-reader refusal while visible.
                for token, role in ((reader, READER), (None, None)):
                    stock_update(native.opener, token, role, False)
                    compare_sites(current, root_rows(SITES))
                    observe_reader(native, reader, current, flags)
    require(exact(get_surface(original_uid), original) and exact(get_surface(schema), new_surface),
            'visibility change unexpectedly modified a model')
    final_added, final_tab = new_route_ids(routes, root_rows('desktopRoutes', tree='false'), title, schema)
    require(final_added == added and final_tab == tab, 'unexpected route identity after the inverse')
    preserve_roles(roles, role_state(native, root), added)
    print('CORE/UI: saved stock selected-site action, exact two-ID update and inverse, catalog ACL and unchanged neighbours verified')
    if browser is not None:
        print('UI-01: stock Chromium cancel, two-row confirmation and confirmed inverse; reader, guest and neighbours verified')
