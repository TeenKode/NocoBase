"""Exercise native relation field authoring without replacing existing pages."""

COLLECTION = 'schoolRepresentationPeriods'
FIELDS = ['title', 'person', 'representative', 'startsOn', 'endsBefore', 'basisReference']


def exercise(call, root, reader):
    title = 'Синтетическая проверка связанных полей'
    values = {
        'version': '1', 'mode': 'create',
        'navigation': {'group': {'title': 'Синтетическая проверка UI', 'icon': 'FolderOpenOutlined'},
                       'item': {'title': title, 'icon': 'TableOutlined'}},
        'page': {'title': title},
        'defaults': {'collections': {COLLECTION: {'popups': {
            'addNew': {'name': 'Добавить представительство', 'description': 'Синтетическая форма.'},
            'edit': {'name': 'Изменить представительство', 'description': 'Синтетическая форма.'},
            'view': {'name': 'Карточка представительства', 'description': 'Синтетическая карточка.'},
            'associations': {
                'person': {'view': {'name': 'Представляемое лицо', 'description': 'Синтетическая карточка лица.'}},
                'representative': {'view': {'name': 'Представитель', 'description': 'Синтетическая карточка представителя.'}},
            },
        }}}},
        'tabs': [{'title': 'Реестр', 'key': 'registry', 'blocks': [{'key': 'representation',
                   'type': 'table', 'collection': COLLECTION, 'fields': FIELDS,
                   'actions': ['addNew'], 'recordActions': ['view', 'edit']}]}],
    }
    result = call('flowSurfaces:applyBlueprint', token=root, values=values)
    uid = result['target']['pageSchemaUid']
    if not isinstance(uid, str) or not uid or len(uid) > 128:
        raise ValueError('Unexpected native page UID')
    request = {'target': {'pageSchemaUid': uid}}
    readback = call('flowSurfaces:get', token=root, query={'pageSchemaUid': uid})
    verify_surface(readback)
    exported = call('flowSurfaces:exportBlueprint', token=root, values=request, expected=(200, 400))
    authorized_request = request
    if exported is None:
        # Use the exact request that succeeds for root as the ACL control.
        # A strict export rejected for everyone cannot prove authorization.
        authorized_request = {**request, 'options': {'unsupported': 'warn'}}
        warned = call('flowSurfaces:exportBlueprint', token=root,
                      values=authorized_request, expected=(200, 400))
        if warned is None:
            raise ValueError('No successful administrator export; ACL evidence unavailable')
        assert warned['document']['target']['pageSchemaUid'] == uid
        assert warned.get('unsupported') or warned.get('warnings'), 'Strict refusal without export diagnostics'
        print('UI-01 OPEN: strict blueprint export refused; warning export is not accepted for portability')
    else:
        verify_export(exported, uid)
        print('UI-01: strict blueprint export verified')
    for token in (None, reader):
        if call('flowSurfaces:exportBlueprint', token=token, values=authorized_request, expected=(401, 403)) is not None:
            raise ValueError('Unauthorized blueprint export returned metadata')
    print('UI-01: persisted native relation columns and add/edit/view actions verified; non-admin blueprint export denied')


def as_list(value):
    return value if isinstance(value, list) else [value] if isinstance(value, dict) else []


def nodes(node):
    if not isinstance(node, dict):
        return
    yield node
    for value in node.get('subModels', {}).values():
        for child in as_list(value):
            yield from nodes(child)


def verify_surface(readback):
    tables = [node for node in nodes(readback['tree']) if node.get('use') == 'TableBlockModel']
    assert len(tables) == 1, 'Expected one persisted table'
    sub = tables[0]['subModels']
    columns = as_list(sub.get('columns'))
    paths = [column['stepParams']['fieldSettings']['init']['fieldPath']
             for column in columns if column.get('use') == 'TableColumnModel']
    assert paths == FIELDS, f'Persisted column mismatch: {paths}'
    assert 'AddNewActionModel' in [a.get('use') for a in as_list(sub.get('actions'))]
    action_columns = [c for c in columns if c.get('use') == 'TableActionsColumnModel']
    assert len(action_columns) == 1
    actions = as_list(action_columns[0].get('subModels', {}).get('actions'))
    assert {'ViewActionModel', 'EditActionModel'} <= {a.get('use') for a in actions}


def verify_export(exported, uid):
    document = exported['document']
    assert document['target']['pageSchemaUid'] == uid and document['mode'] == 'replace'
    tables = [block for tab in document['tabs'] for block in tab['blocks']
              if block.get('collection') == COLLECTION and block.get('type') == 'table']
    assert len(tables) == 1
    table = tables[0]
    def names(items, key):
        return [item if isinstance(item, str) else item[key] for item in items]
    assert names(table['fields'], 'field') == FIELDS
    assert 'addNew' in names(table['actions'], 'type')
    assert {'view', 'edit'} <= set(names(table['recordActions'], 'type'))
