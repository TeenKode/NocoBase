"""Synthetic API and PostgreSQL proofs for the isolated scalar REPORT bridge."""
from domain_period_inventory import REPORT_PAIR, REPORT_REFS, REPORT_SELECTIONS
from period_model_reapply_ci import snapshot
from report_versions_ci import DRAFTS, FORMS, OLD_TITLE, CASE_REJECTION, EXPECTED_DENIAL, get, key, query, rows

CATALOG = f'''SELECT oid,conname,convalidated,pg_get_constraintdef(oid,false) FROM pg_constraint
WHERE conrelid='public."{REPORT_SELECTIONS}"'::regclass
  AND conname IN ('{REPORT_REFS[0][2]}','{REPORT_REFS[1][2]}','{REPORT_PAIR}') ORDER BY conname;'''
SCHOOL_REPORT_TABLES = (DRAFTS, FORMS, REPORT_SELECTIONS)
MISSING = '9223372036854775807'
FIRST = f'SELECT id FROM public."{REPORT_SELECTIONS}" ORDER BY id LIMIT 1'
LAST = f'SELECT id FROM public."{REPORT_SELECTIONS}" ORDER BY id DESC LIMIT 1'
START = 'BEGIN; SET LOCAL ROLE otkrytie_v2_ci; '
BAD_SQL = []
for column, parent, constraint in REPORT_REFS:
    BAD_SQL.extend([
        (START + f'UPDATE public."{REPORT_SELECTIONS}" SET "{column}"={MISSING} WHERE id=({FIRST}); ROLLBACK;',
         ('23503', constraint)),
        (START + f'DELETE FROM public."{parent}" WHERE id=(SELECT "{column}" FROM public."{REPORT_SELECTIONS}" '
         'ORDER BY id LIMIT 1); ROLLBACK;', ('23503', constraint)),
        (START + f'UPDATE public."{REPORT_SELECTIONS}" SET "{column}"=NULL WHERE id=({FIRST}); ROLLBACK;',
         ('23502', column)),
    ])
BAD_SQL.append((
    START + f'''UPDATE public."{REPORT_SELECTIONS}" SET ("draftId","formDefinitionId")=
(SELECT "draftId","formDefinitionId" FROM public."{REPORT_SELECTIONS}" ORDER BY id LIMIT 1)
WHERE id=({LAST}); ROLLBACK;''', ('23505', REPORT_PAIR)))
BAD_SQL = tuple(BAD_SQL)


def constraint_definitions(raw):
    if not isinstance(raw, bytes):
        raise ValueError('Missing report constraint evidence')
    definitions = {}
    shapes = dict([(name, 'FOREIGN KEY (') for _, _, name in REPORT_REFS] + [(REPORT_PAIR, 'UNIQUE (')])
    for line in raw.decode('ascii').splitlines():
        oid, name, validated, definition = line.split('|', 3)
        if (not oid.isdigit() or int(oid) <= 0 or name not in shapes or name in definitions
                or validated != 't' or not definition.startswith(shapes[name])):
            raise ValueError('Invalid report constraint evidence')
        definitions[name] = definition
    if definitions.keys() != shapes.keys():
        raise ValueError('Unexpected report constraint inventory')
    return definitions


def report_snapshot(pg):
    return snapshot(pg, SCHOOL_REPORT_TABLES)


def verify_physical(pg):
    raw = pg(CATALOG)
    constraint_definitions(raw)
    before = report_snapshot(pg)
    populated = before[REPORT_SELECTIONS].partition(b'|')[0]
    if not populated.isdigit() or int(populated) < 2:
        raise ValueError('Physical report checks require two populated synthetic links')
    for sql, expected in BAD_SQL:
        pg(sql, expected=expected)
        if report_snapshot(pg) != before or pg(CATALOG) != raw:
            raise ValueError('Rejected report constraint mutation changed data or catalog')
    return raw


def create(call, root, name, **values):
    record_id = key(call(name + ':create', token=root, values=values, expected=(200, 201)))
    return get(call, root, name, record_id)


def id_text(value):
    if type(value) not in (str, int) or not str(value).isascii() or not str(value).isdigit():
        raise ValueError('Missing exact positive native ID')
    number = int(value)
    if not (0 < number < int(MISSING)) or type(value) is int and number >= 2**53:
        raise ValueError('Unsafe JSON number or out-of-range native ID')
    return str(value)


def exact_id(row):
    return id_text(row['id'])


def exercise(call, root, accounts):
    """Check raw ID transport, guarded mutations and ordinary authorized role boundaries."""
    legacy, = rows(call, root, DRAFTS, **query(title=OLD_TITLE))
    original_draft = get(call, root, DRAFTS, exact_id(legacy))
    if rows(call, root, REPORT_SELECTIONS, **query(draftId=exact_id(legacy))):
        raise ValueError('Legacy free-text caused an inferred report link')
    # Native Snowflake IDs can currently fit in a JS safe integer; exercise
    # an independent explicit BIGINT case beyond that limit using existing
    # native ID fields, never by changing the production model.
    explicit = ('9007199254741005', '9007199254741001', '9007199254741003')
    second_draft = create(call, root, DRAFTS, id=explicit[0],
                          title='Второй синтетический черновик для ссылок')
    version_a = create(call, root, FORMS, id=explicit[1], title='Версия А для ссылок (CI)',
                       formCode='INTERNAL-SYNTHETIC', formVersion=legacy['definitionVersion'])
    version_b = create(call, root, FORMS, id=explicit[2], title='Версия Б для ссылок (CI)',
                       formCode='INTERNAL-SYNTHETIC', formVersion='demo-v2')
    if tuple(exact_id(r) for r in (second_draft, version_a, version_b)) != explicit:
        raise ValueError('Native target API did not preserve exact large BIGINT IDs')
    links = []
    for n, (draft, form) in enumerate([(legacy, version_a), (legacy, version_b), (second_draft, version_a)], 1):
        fields = {'title': 'Синтетическая ссылка ' + str(n), 'draftId': exact_id(draft),
                  'formDefinitionId': exact_id(form)}
        link = create(call, root, REPORT_SELECTIONS, **fields)
        if (link['title'] != fields['title'] or
                any(id_text(link[field]) != fields[field] for field in ('draftId', 'formDefinitionId'))):
            raise ValueError('Native scalar report IDs changed in transport')
        links.append(link)
    # A small-ID control prevents a rounding-generated FK refusal from
    # masquerading as explicit JSON string validation.
    small_draft = create(call, root, DRAFTS, id='713701', title='Числовой контроль черновика (CI)')
    small_form = create(call, root, FORMS, id='713702', title='Числовой контроль версии (CI)',
                        formCode='INTERNAL-SYNTHETIC', formVersion='small-v1')
    if key(small_draft) != '713701' or key(small_form) != '713702':
        raise ValueError('Native small-ID transport control did not preserve explicit fixture IDs')
    selected = {'filterByTk': key(links[0])}
    states = {name: {key(r): r for r in rows(call, root, name)} for name in SCHOOL_REPORT_TABLES}

    def unchanged():
        if any({key(r): r for r in rows(call, root, name)} != value for name, value in states.items()):
            raise ValueError('A rejected report operation changed native records')

    # Transport must fail closed, especially if a JSON number was rounded.
    fields = {'title': 'Невалидная ссылка (CI)', 'draftId': exact_id(second_draft),
              'formDefinitionId': exact_id(version_b)}  # valid but previously unused pair
    small_fields = dict(fields, draftId=key(small_draft), formDefinitionId=key(small_form))
    negatives = [dict(fields, draftId=exact_id(legacy), formDefinitionId=exact_id(version_a))]
    for field, target in [('draftId', second_draft), ('formDefinitionId', version_b)]:
        for value in (None, '', '0', '1.2', '1e3', ' '+exact_id(target), exact_id(target)+'\n',
                      int(exact_id(target)), {}, MISSING):
            negatives.append(dict(fields, **{field: value}))
        negatives.append({key: val for key, val in fields.items() if key != field})
        negatives.append(dict(small_fields, **{field: int(small_fields[field])}))
    for request in negatives:
        call(REPORT_SELECTIONS + ':create', token=root, values=request, expected=CASE_REJECTION)
        unchanged()
    for field in ('draftId', 'formDefinitionId'):
        for forbidden in (MISSING, int(small_fields[field])):
            call(REPORT_SELECTIONS + ':update', token=root, query=selected, values={field: forbidden},
                 expected=CASE_REJECTION)
            unchanged()
    call(REPORT_SELECTIONS + ':update', token=root, query=selected,
         values={'formDefinitionId': exact_id(version_b)}, expected=CASE_REJECTION)
    unchanged()
    for parent, record in ((DRAFTS, legacy), (FORMS, version_a)):
        call(parent + ':destroy', token=root, query={'filterByTk': key(record)}, post=True, expected=CASE_REJECTION)
        unchanged()

    aggregate = {'measures': [{'field': ['id'], 'aggregation': 'count', 'alias': 'edgeCount'}]}
    count = call(REPORT_SELECTIONS + ':query', token=root, values=aggregate)
    if (not isinstance(count, list) or len(count) != 1
            or str(count[0].get('edgeCount')) != str(len(states[REPORT_SELECTIONS]))):
        raise ValueError('Missing positive control for a real bridge aggregate')
    for role, token in accounts.items():
        if role:
            configured = rows(call, root, f'roles/{role}/resources', appends='actions',
                              **query(name=REPORT_SELECTIONS, dataSourceKey='main'))
            if len(configured) != 1 or configured[0]['usingActionsConfig'] is not True or configured[0]['actions'] != []:
                raise ValueError('Missing exact default deny for the scalar report bridge')
        by_role = {'token': token, **({'role': role} if role else {})}
        if role == 'member':
            draft_query = {'filterByTk': key(legacy)}
            allowed = call(DRAFTS + ':get', **by_role, query=draft_query)
            if key(allowed) != key(legacy) or allowed['title'] != OLD_TITLE:
                raise ValueError('Missing positive authorized draft control')
            projected = call(DRAFTS + ':get', **by_role, query=dict(draft_query, appends=REPORT_SELECTIONS),
                             expected=(200, 400, 403, 404, 422))
            if projected is not None and projected != allowed:
                raise ValueError('Allowed draft exposed a different projection with a bridge append')
        for action, operation in (
            ('list', {'query': query(draftId=exact_id(legacy))}), ('get', {'query': selected}),
            ('create', {'values': fields}), ('update', {'query': selected, 'values': {'title': 'Запрещено (CI)'}}),
            ('destroy', {'query': selected, 'post': True}), ('export', {'post': True}),
            ('query', {'values': aggregate}),
        ):
            call(REPORT_SELECTIONS + ':' + action, **by_role, expected=EXPECTED_DENIAL, **operation)
            unchanged()
    # Native metadata is authoritative about the absence of associations.
    as_fields = rows(call, root, 'fields', **query(collectionName=REPORT_SELECTIONS))
    for field in as_fields:
        if field.get('target') in SCHOOL_REPORT_TABLES or field.get('type') in ('belongsTo', 'hasMany', 'hasOne', 'belongsToMany'):
            if field.get('name') not in ('createdBy', 'updatedBy'):
                raise ValueError('Report link produced an unexpected native association')
    for name in (DRAFTS, FORMS):
        if any(f.get('target') == REPORT_SELECTIONS or f.get('name') == REPORT_SELECTIONS
               for f in rows(call, root, 'fields', **query(collectionName=name))):
            raise ValueError('A parent acquired a reverse report association')
    if original_draft != get(call, root, DRAFTS, key(legacy)):
        raise ValueError('An explicit report edge rewrote legacy text or metadata')
    # Unlink affects only this edge. All original rows remain; other links
    # keep the parent pinned. Keep populated links for lifecycle/restore SQL.
    unlink = links[-1]
    call(REPORT_SELECTIONS + ':destroy', token=root, query={'filterByTk': key(unlink)}, post=True, expected=(200, 204))
    if rows(call, root, REPORT_SELECTIONS, **query(id=key(unlink))):
        raise ValueError('Explicit unlink did not persist')
    states[REPORT_SELECTIONS].pop(key(unlink))
    unchanged()
    call(DRAFTS + ':destroy', token=root, query={'filterByTk': key(second_draft)}, post=True, expected=(200, 204))
    states[DRAFTS].pop(key(second_draft))
    unchanged()
    print('REPORT: exact scalar draft/version IDs, no reverse metadata, ACL, duplicate-pair and deletion guards verified')
