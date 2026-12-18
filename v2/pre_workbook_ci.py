"""Synthetic PRE projection and checks for the pinned Community XLSX response."""
import io
import json
from pathlib import Path
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from xml.etree import ElementTree as ET
import zipfile


COLLECTION = 'ciPreReconciliation'
TITLE = 'PRE-private-reconciliation'
DAY = '2026-12-31'
METRICS = (
    ('activeDepartments', 'Подразделения в периметре, ед.'),
    ('scopedGroups', 'Группы выбранного года, ед.'),
    ('scopedGroupsWithDatedHistory', 'Группы с датированной историей, ед.'),
    ('groupsWithActiveEnrollments', 'Группы с активным зачислением, ед.'),
    ('activeEnrollmentPeriods', 'Активные периоды зачисления, ед.'),
    ('distinctEnrolledPeople', 'Разные зачисленные, чел.'),
)
COLUMNS = (('scenario', 'Пример (синтетика)'), ('observedOn', 'Дата среза'),
           ('basis', 'Основание и ограничение'), *METRICS)
LABELS = ('Обычный срез', 'Подтверждённый ноль')
BASIS = 'Синтетика. Сверка агрегатов, не 85-К. Источник не удостоверен.'
CANARY = 'ci-pre-no-export-731a'
DECOY = 'ci-pre-outside-scope-9bb4'
FIELDS = tuple(name for name, _ in COLUMNS)
HEADERS = tuple(title for _, title in COLUMNS)
PROJECTION = {'observedOn', *(name for name, _ in METRICS)}
GOLDEN = ((1, 2, 2, 2, 2, 2), (1, 1, 1, 0, 0, 0))
LIMIT = 128 * 1024
PARTS = frozenset({
    '[Content_Types].xml', '_rels/.rels', 'docProps/core.xml', 'docProps/app.xml',
    'xl/workbook.xml', 'xl/_rels/workbook.xml.rels', 'xl/styles.xml',
    'xl/theme/theme1.xml', 'xl/worksheets/sheet1.xml',
})
SHEET = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
IGNORABLE = '{http://schemas.openxmlformats.org/markup-compatibility/2006}Ignorable'
DESCENT = '{http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac}dyDescent'
REL = '{http://schemas.openxmlformats.org/package/2006/relationships}'
REL_ID = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id'
CONTENT = '{http://schemas.openxmlformats.org/package/2006/content-types}'
CORE = '{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}'
APP = '{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}'
VT = '{http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes}'
DC = '{http://purl.org/dc/elements/1.1/}'
DCTERMS = '{http://purl.org/dc/terms/}'
XSI = '{http://www.w3.org/2001/XMLSchema-instance}'
OFFICE_TYPES = 'application/vnd.openxmlformats-officedocument.'
CONTENT_TYPES = {
    'rels': 'application/vnd.openxmlformats-package.relationships+xml',
    'xml': 'application/xml',
    'vml': OFFICE_TYPES + 'vmlDrawing',  # Streaming writer declares it without emitting a VML part.
    '/xl/workbook.xml': OFFICE_TYPES + 'spreadsheetml.sheet.main+xml',
    '/xl/worksheets/sheet1.xml': OFFICE_TYPES + 'spreadsheetml.worksheet+xml',
    '/xl/theme/theme1.xml': OFFICE_TYPES + 'theme+xml',
    '/xl/styles.xml': OFFICE_TYPES + 'spreadsheetml.styles+xml',
    '/docProps/core.xml': 'application/vnd.openxmlformats-package.core-properties+xml',
    '/docProps/app.xml': OFFICE_TYPES + 'extended-properties+xml',
}
APP_FIELDS = {
    'Application': 'Microsoft Excel', 'DocSecurity': '0', 'ScaleCrop': 'false', 'Company': None,
    'LinksUpToDate': 'false', 'SharedDoc': 'false', 'HyperlinksChanged': 'false', 'AppVersion': '16.0300',
}


def checked_rows(raw):
    """Trust neither the replay handoff shape nor a swapped fixture pair."""
    if not isinstance(raw, list) or len(raw) != len(GOLDEN):
        raise ValueError('Expected two qualified synthetic PRE projections')
    for row, numbers in zip(raw, GOLDEN, strict=True):
        if (not isinstance(row, dict) or row.keys() != PROJECTION or row['observedOn'] != DAY
                or any(type(row[key]) is not int or row[key] != n
                       for (key, _), n in zip(METRICS, numbers, strict=True))):
            raise ValueError('Unexpected synthetic PRE replay projection')
    return raw


def project(argv=None):
    # CI subprocess only. No exporter, credential, path or raw receipt metadata
    # in stdout; replay uses the same parsed file and fixed public statement.
    import pre_enrollment_as_of as pre
    import pre_observation as observation

    parser = observation.PrivateParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--receipt', type=Path, required=True)
    pre.add_snapshot_arguments(parser)
    args = parser.parse_args(argv)
    try:
        with observation.private_directory(args.receipt) as (directory, name):
            metrics = observation.replay(args, directory, name)
        if any(value > 2_147_483_647 for value in metrics.values()):
            raise observation.Refused('workbook_count_out_of_range')
    except (observation.Refused, pre.Refused) as exc:
        print(f'PRE observation unavailable: {exc}', file=sys.stderr)
        return 1
    except OSError:
        print('PRE observation unavailable: receipt_file_error', file=sys.stderr)
        return 1
    print(json.dumps({'observedOn': args.observed_on, **metrics}, sort_keys=True))
    return 0


def xml_parts(blob):
    if not 0 < len(blob) <= LIMIT:
        raise ValueError('Unexpected native XLSX size')
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as package:
            files = package.infolist()
            if (len(files) != len(PARTS) or {f.filename for f in files} != PARTS
                    or sum(f.file_size for f in files) > 2 * LIMIT):
                raise ValueError('Unexpected native XLSX member inventory')
            parts = {}
            for filename in PARTS:
                data = package.read(filename).decode('utf-8')
                # ElementTree skips processing instructions, including stylesheet links.
                if ('<!' in data or '<?' in re.sub(r'\A<\?xml [^?<>]+\?>', '', data)
                        or CANARY in data or DECOY in data):
                    raise ValueError('Native XLSX contains unsafe XML or a denied value')
                parts[filename] = ET.fromstring(data)
            return parts
    except (zipfile.BadZipFile, ET.ParseError, UnicodeError, RuntimeError) as exc:
        raise ValueError('Invalid native XLSX package') from exc


def relationships(part, expected):
    found = {}
    for item in part:
        rid, target, kind = item.get('Id'), item.get('Target'), item.get('Type', '')
        if (item.tag != REL + 'Relationship' or item.attrib.keys() != {'Id', 'Type', 'Target'}
                or not rid or rid in found or not kind.startswith((
                    'http://schemas.openxmlformats.org/officeDocument/2006/relationships/',
                    'http://schemas.openxmlformats.org/package/2006/relationships/'))):
            raise ValueError('Unexpected native XLSX relationship')
        found[rid] = (kind.rsplit('/', 1)[-1], target)
    if part.tag != REL + 'Relationships' or set(found.values()) != expected or len(found) != len(expected):
        raise ValueError('Unexpected native XLSX relationship targets')
    return found


def check_package(parts):
    types, content = parts['[Content_Types].xml'], {}
    for item in types:
        key_type = {CONTENT + 'Default': 'Extension', CONTENT + 'Override': 'PartName'}.get(item.tag)
        key = item.get(key_type) if key_type else None
        if (not key or key in content or len(item) or item.text
                or item.attrib.keys() != {key_type, 'ContentType'}
                or key.startswith('/') != (key_type == 'PartName')):
            raise ValueError('Unexpected native XLSX content manifest entry')
        content[key] = item.get('ContentType')
    if types.tag != CONTENT + 'Types' or types.attrib or content != CONTENT_TYPES:
        raise ValueError('Unexpected native XLSX content manifest')

    core, app = parts['docProps/core.xml'], parts['docProps/app.xml']
    if (core.tag != CORE + 'coreProperties' or core.attrib or len(core) != 4
            or {node.tag for node in core} != {
                DC + 'creator', CORE + 'lastModifiedBy', DCTERMS + 'created', DCTERMS + 'modified'}):
        raise ValueError('Unexpected native XLSX core metadata')
    for item in core:
        if (len(item) or (item.tag.startswith(DCTERMS) and (
                item.attrib != {XSI + 'type': 'dcterms:W3CDTF'}
                or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', item.text or '')))
                or (not item.tag.startswith(DCTERMS) and (item.attrib or item.text != 'ExcelJS'))):
            raise ValueError('Unexpected native XLSX creator or timestamp')
    found = {item.tag: item for item in app}
    if (app.tag != APP + 'Properties' or app.attrib or len(found) != len(app)
            or found.keys() != {APP + field for field in (*APP_FIELDS, 'HeadingPairs', 'TitlesOfParts')}
            or any(found[APP + field].attrib or len(found[APP + field]) or found[APP + field].text != value
                   for field, value in APP_FIELDS.items())):
        raise ValueError('Unexpected native XLSX application metadata')
    for name, tags, values, attributes in (
            ('HeadingPairs', ('vector', 'variant', 'lpstr', 'variant', 'i4'),
             (None, None, 'Worksheets', None, '1'), {'size': '2', 'baseType': 'variant'}),
            ('TitlesOfParts', ('vector', 'lpstr'), (None, 'Data'), {'size': '1', 'baseType': 'lpstr'})):
        item = found[APP + name]
        descendants = list(item.iter())[1:]
        if (item.attrib or len(item) != 1 or tuple(x.tag for x in descendants) != tuple(VT + tag for tag in tags)
                or tuple(x.text for x in descendants) != values or descendants[0].attrib != attributes
                or any(node.attrib for node in descendants[1:])):
            raise ValueError('Unexpected native XLSX sheet inventory metadata')

    style = parts['xl/styles.xml']
    defaults = style.findall(f'./{SHEET}cellXfs/{SHEET}xf')
    if (style.tag != SHEET + 'styleSheet' or style.find(SHEET + 'numFmts') is not None
            or not defaults or len(defaults[0])
            or defaults[0].attrib != {'numFmtId': '0', 'fontId': '0', 'fillId': '0', 'borderId': '0', 'xfId': '0'}):
        raise ValueError('Native workbook default count display is not General')


def stock_layout(root, name, ignorable, layout):
    """Only the elements the pinned streaming writer actually emits."""
    if (root.tag != SHEET + name or root.attrib != {IGNORABLE: ignorable} or (root.text or '').strip()
            or [node.tag for node in root] != [SHEET + tag for tag, _ in layout]):
        raise ValueError('Unexpected native ' + name + ' structure')
    for node, (_, attrs) in zip(root, layout, strict=True):
        # None marks the one container, whose children are checked separately.
        if ((node.tail or '').strip() or (node.text or '').strip()
                or node.attrib != (attrs or {}) or (attrs is not None and len(node))):
            raise ValueError('Unexpected native ' + name + ' metadata')


def check_workbook(blob, expected):
    parts = xml_parts(blob)
    check_package(parts)
    relationships(parts['_rels/.rels'], {
        ('officeDocument', 'xl/workbook.xml'), ('core-properties', 'docProps/core.xml'),
        ('extended-properties', 'docProps/app.xml'),
    })
    refs = relationships(parts['xl/_rels/workbook.xml.rels'], {
        ('worksheet', 'worksheets/sheet1.xml'), ('styles', 'styles.xml'), ('theme', 'theme/theme1.xml'),
    })
    workbook, sheet = parts['xl/workbook.xml'], parts['xl/worksheets/sheet1.xml']
    stock_layout(workbook, 'workbook', 'x15', (
        ('fileVersion', {'appName': 'xl', 'lastEdited': '5', 'lowestEdited': '5', 'rupBuild': '9303'}),
        ('workbookPr', {'defaultThemeVersion': '164011', 'filterPrivacy': '1'}),
        ('sheets', None),
        ('calcPr', {'calcId': '171027'}),
    ))
    names = workbook[2]
    if len(names) != 1:
        raise ValueError('Unexpected native workbook sheet count')
    name = names[0]
    rid = name.get(REL_ID)
    if (name.tag != SHEET + 'sheet' or len(name) or (name.text or '').strip() or (name.tail or '').strip()
            or name.attrib != {'name': 'Data', 'sheetId': '1', 'state': 'visible', REL_ID: rid}
            or refs.get(rid) != ('worksheet', 'worksheets/sheet1.xml')):
        raise ValueError('Unexpected native workbook sheet identity')
    stock_layout(sheet, 'worksheet', 'x14ac', (
        ('sheetFormatPr', {'defaultRowHeight': '20', 'outlineLevelRow': '0', 'outlineLevelCol': '0',
                           DESCENT: '55', 'customHeight': '1'}),
        ('sheetData', None),
        ('pageMargins', {'left': '0.7', 'right': '0.7', 'top': '0.75', 'bottom': '0.75',
                         'header': '0.3', 'footer': '0.3'}),
        ('pageSetup', {'orientation': 'portrait', 'horizontalDpi': '4294967295', 'verticalDpi': '4294967295',
                       'scale': '100', 'fitToWidth': '1', 'fitToHeight': '1'}),
    ))
    table = sheet[1]
    if len(table) != len(expected):
        raise ValueError('Unexpected native workbook row count')
    for index, (row, want) in enumerate(zip(table, expected, strict=True), 1):
        columns = [n for n, value in enumerate(want, 1) if value is not None]
        if not columns:
            raise ValueError('Native workbook row requires a literal cell')
        attrs = {'r': str(index), 'spans': f'{columns[0]}:{columns[-1]}', DESCENT: '0.25'}
        if index == 1:
            attrs.update(s='1', customFormat='1')
        if (row.tag != SHEET + 'row' or row.attrib != attrs
                or (row.text or '').strip() or (row.tail or '').strip()):
            raise ValueError('Native workbook row address or visibility mismatch')
        values = {}
        for cell in row:
            match = re.fullmatch(r'([A-Z])(' + str(index) + r')', cell.get('r', ''))
            if (cell.tag != SHEET + 'c' or not match or len(cell) != 1
                    or not cell.attrib.keys() <= {'r', 't', 's'} or cell[0].attrib
                    or cell[0].tag != SHEET + 'v' or len(cell[0])
                    or any((text or '').strip() for text in (cell.text, cell.tail, cell[0].tail))):
                raise ValueError('Unexpected native workbook cell structure')
            column, value, kind = ord(match[1]) - ord('A'), cell[0].text, cell.get('t', 'n')
            if column >= len(want) or column in values:
                raise ValueError('Unexpected native workbook cell address')
            if kind == 'n' and cell.get('s', '0') == '0' and re.fullmatch(r'0|[1-9][0-9]{0,9}', value or ''):
                values[column] = int(value)
            elif kind == 'str' and value and not re.match(r'^\s*[=+@-]|^[\t\r\n]', value):
                values[column] = value
            else:
                raise ValueError('Unexpected native workbook cell type')
        if tuple(values.get(n) for n in range(len(want))) != want:
            raise ValueError('Native workbook values do not match the qualified projection')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Native:
    def __init__(self, port):
        self.base = f'http://127.0.0.1:{port}'
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path, *, token=None, role=None, values=None, query=(), status=(200,)):
        headers = {'X-Authenticator': 'basic'}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        if role is not None:
            headers['X-Role'] = role
        data = None
        if values is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(values, ensure_ascii=True).encode('ascii')
        url = self.base + path + ('?' + urllib.parse.urlencode(query) if query else '')
        request = urllib.request.Request(url, data=data, headers=headers)
        try:
            response = self.opener.open(request, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            body = response.read(LIMIT + 1)
            if response.status not in status or len(body) > LIMIT:
                raise ValueError(f'Native synthetic {path.rsplit(":", 1)[-1]} unexpected HTTP status or size: {response.status}')
            return response.status, response.headers, body

    def api(self, name, *, status=(200,), **kwargs):
        _, _, body = self.request('/api/' + name, status=status, **kwargs)
        return json.loads(body).get('data') if body else None

    def login(self, account, password, role):
        result = self.api('auth:signIn', values={'account': account, 'password': password})
        token = result.get('token') if isinstance(result, dict) else None
        if not isinstance(token, str) or not token:
            raise ValueError('Unexpected synthetic PRE native principal')
        state = self.api('roles:check', token=token, role=role)
        if (not isinstance(state, dict) or state.get('role') != role or state.get('allowAll') is not (role == 'root')
                or (role != 'root' and state.get('allowConfigure') is not False)):
            raise ValueError('Unexpected synthetic PRE native principal rights')
        return {'token': token, 'role': role}


def exercise(client, root, rows):
    checked_rows(rows)
    root = client.login(*root, 'root')
    api = client.api
    fields = [{'name': key, 'title': label, 'interface': 'integer' if key in PROJECTION - {'observedOn'} else 'input'}
              for key, label in COLUMNS]
    fields += [{'name': 'included', 'interface': 'checkbox'}, {'name': 'note', 'interface': 'input'}]
    api('collections:apply', **root, values={'name': COLLECTION, 'title': 'Вымышленная сверка PRE (CI)', 'fields': fields})
    view_scope = api('dataSources/main/rolesResourcesScopes:create', **root, status=(200, 201), values={
        'name': 'ci-pre-eligible', 'resourceName': COLLECTION, 'scope': {'included': {'$eq': True}},
    })['id']

    def role_for(role, action):
        password = secrets.token_hex(24)
        api('roles:create', **root, status=(200, 201), values={
            'name': role, 'title': role, 'allowConfigure': False, 'allowNewMenu': False,
            'default': False, 'strategy': {'actions': []}, 'snippets': ['!ui.*', '!pm', '!pm.*', '!app'],
        })
        grant = {'name': action, 'fields': list(FIELDS), 'scopeId': view_scope}
        api('roles:applyDataPermissions', **root, query={'filterByTk': role}, values={
            'dataSourceKey': 'main', 'resources': [{'name': COLLECTION, 'usingActionsConfig': True, 'actions': [grant]}],
        })
        resource, = api(f'roles/{role}/resources:list', **root, query={'pageSize': 10, 'appends': 'actions'})
        saved, = resource['actions']
        if (resource['name'] != COLLECTION or resource['dataSourceKey'] != 'main'
                or resource['usingActionsConfig'] is not True or saved['name'] != action
                or set(saved['fields']) != set(FIELDS) or str(saved['scopeId']) != str(view_scope)):
            raise ValueError('Unexpected synthetic PRE export role grant')
        person = api('users:create', **root, status=(200, 201), values={
            'username': role, 'nickname': role, 'email': role + '@example.test', 'password': password, 'roles': [role],
        })
        key = str(person['id'])
        if not re.fullmatch(r'[1-9][0-9]{0,18}', key):
            raise ValueError('Missing synthetic PRE user identity')
        membership = api(f'users/{key}/roles:list', **root, query={'pageSize': 5})
        if not isinstance(membership, list) or [group.get('name') for group in membership] != [role]:
            raise ValueError('Synthetic PRE user has unexpected native roles')
        return client.login(role, password, role)

    def create(row, scenario, included):
        values = {**row, 'scenario': scenario, 'basis': BASIS, 'included': included, 'note': CANARY}
        return api(COLLECTION + ':create', **root, status=(200, 201), values=values)

    staged = [create(row, label, True) for row, label in zip(rows, LABELS, strict=True)]
    hidden = create(rows[0], DECOY, False)
    query = {'pageSize': 10, 'sort': 'id'}
    before = api(COLLECTION + ':list', **root, query=query)
    if (not isinstance(before, list) or len(before) != 3
            or [str(row['id']) for row in before] != [str(row['id']) for row in [*staged, hidden]]):
        raise ValueError('Unverified staged synthetic PRE identities')
    expected = [HEADERS, *(tuple({'scenario': label, 'basis': BASIS, **row}[key] for key in FIELDS)
                           for row, label in zip(rows, LABELS, strict=True))]
    if (any(item['note'] != CANARY for item in before)
            or before[2]['scenario'] != DECOY or before[2]['included'] is not False
            or any(record['included'] is not True
                   or any(record[key] != value or type(record[key]) is not type(value)
                          for key, value in zip(FIELDS, want, strict=True))
                   for record, want in zip(before[:2], expected[1:], strict=True))):
        raise ValueError('Unexpected staged synthetic PRE rows')

    exporter = role_for('ciPreExportOnly', 'export')
    viewer = role_for('ciPreWorkbookViewOnly', 'view')
    viewed = api(COLLECTION + ':list', **viewer, query=query)
    if len(viewed) != 2 or {row['scenario'] for row in viewed} != set(LABELS) or any('note' in row for row in viewed):
        raise ValueError('Missing positive scoped synthetic viewer control')
    for action, values, params in (
        ('list', None, query), ('get', None, {'filterByTk': str(staged[0]['id'])}),
        ('create', {key: staged[0][key] for key in FIELDS}, ()),
        ('update', {'basis': BASIS}, {'filterByTk': str(staged[0]['id'])}),
    ):
        api(COLLECTION + ':' + action, **exporter, values=values, query=params, status=(401, 403))

    def export(principal, *, columns=COLUMNS, fields=None, filter_=None, denied=False):
        query = [('title', TITLE), ('sort', 'id')]
        if fields:
            query += [('fields[]', key) for key in fields]
        if filter_ is not None:
            query += [('filter', json.dumps(filter_))]
        _, headers, body = client.request('/api/' + COLLECTION + ':export', **principal, query=query,
                                          values={'columns': [{'dataIndex': [key], 'title': title} for key, title in columns]},
                                          status=(401, 403) if denied else (200,))
        if denied:
            if (headers.get_content_type() == 'application/octet-stream'
                    or headers.get('Content-Disposition') or body.startswith(b'PK')):
                raise ValueError('Denied native export returned a workbook')
        elif (headers.get_content_type() != 'application/octet-stream'
              or headers.get('Content-Disposition') != 'attachment; filename=' + TITLE + '.xlsx'):
            raise ValueError('Stock exporter did not return the expected XLSX attachment')
        return body

    for principal in ({}, viewer):
        export(principal, denied=True)
    check_workbook(export(exporter), expected)
    check_workbook(export(exporter, fields=FIELDS, filter_={'included': {'$in': [True, False]}}), expected)
    check_workbook(export(exporter, filter_={'included': {'$eq': False}}), [HEADERS])
    for fields in (None, (*FIELDS, 'note')):
        check_workbook(export(exporter, columns=(*COLUMNS, ('note', 'Поле без права')), fields=fields),
                       [(*HEADERS, 'Поле без права'), *(tuple(row) + (None,) for row in expected[1:])])
    for principal in ({}, viewer):
        export(principal, denied=True)
    if api(COLLECTION + ':list', **root, query=query) != before:
        raise ValueError('Synthetic export or denial changed staged PRE records')
    return viewer  # Reuse this scoped synthetic session in the isolated CI runtime only.


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.exit(project())
