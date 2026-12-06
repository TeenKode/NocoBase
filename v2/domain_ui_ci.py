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
    exported = call('flowSurfaces:exportBlueprint', token=root, values=request)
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
    for token in (None, reader):
        call('flowSurfaces:exportBlueprint', token=token, values=request, expected=(401, 403))
    print('UI-01: native relation fields and add/edit/view actions round-tripped; non-admin blueprint export denied')
