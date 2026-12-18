"""Native protection of dated representation; only the owned synthetic HTTPS smoke."""
import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from catalog_role_retirement_ci import BASE, owned


PEOPLE = 'schoolPeople'
PERIODS = 'schoolRepresentationPeriods'
METADATA = 'collections:get'
DESTROY = PEOPLE + ':destroy'
CREATE = {PEOPLE + ':create', PERIODS + ':create'}
READ = {METADATA, PEOPLE + ':list', PERIODS + ':list'}
LIMIT = 512 * 1024
SIZE = 100
# The represented person and their namesake collide as JavaScript Numbers.
# None of these exact bigint strings is used by the other synthetic fixtures.
A, B, C = '9007199254772000', '9007199254772004', '9007199254772001'
EDGE = '9007199254772008'
NAMES = {A: 'Синтетическая карточка CORE-02', B: 'Синтетический представитель CORE-02'}
NAMES[C] = NAMES[A]
HISTORY = {
    'id': EDGE, 'title': 'Синтетический период CORE-02', 'personId': A, 'representativeId': B,
    'startsOn': '2026-09-01', 'endsBefore': '2027-09-01', 'basisReference': 'ci-only-no-document',
}


def require(condition, reason):
    if not condition:
        raise ValueError('Native representation RESTRICT: ' + reason)


def exact(left, right):
    # Whole-record comparison, including types (Python otherwise treats False == 0).
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def mixed_filter():
    return json.dumps({'id': {'$in': [A, C]}}, separators=(',', ':'))


def private_json(raw):
    def unique(items):
        parsed = dict(items)
        require(len(parsed) == len(items), 'duplicate response key')
        return parsed

    def bad_constant(_):
        raise ValueError('non-JSON constant')

    def finite_float(value):
        result = float(value)
        require(float('-inf') < result < float('inf'), 'non-finite JSON number')
        return result

    try:
        require(0 < len(raw) <= LIMIT, 'unbounded response')
        payload = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=bad_constant,
                             parse_float=finite_float)
        require(isinstance(payload, dict), 'not a native response envelope')
        return payload
    except (ValueError, RecursionError):
        raise ValueError('Native representation RESTRICT: invalid private JSON response') from None


class Api:
    """The smoke's pinned-CA, redirect-free, no-proxy opener; opaque root bearer held only in memory."""

    def __init__(self, opener, root):
        require(type(root) is str and 0 < len(root) <= 4096 and re.fullmatch(r'[A-Za-z0-9_.-]+', root),
                'invalid native root session')
        self.opener, self.root = opener, root

    def request(self, action, *, query=None, values=None, expected=200):
        if action == DESTROY:
            # No delete-all, body selectors, fallback requests, or foreign IDs.
            single = any(query == {'filterByTk': key} for key in (A, B))
            mixed = query == {'filter': mixed_filter()}
            control = query == {'filterByTk': C}
            require(values is None and (expected == 500 and (single or mixed) or expected == 200 and control),
                    'refused out-of-fixture delete')
            values = {}
        elif action in CREATE:
            require(query is None and isinstance(values, dict), 'invalid fixture create')
        else:
            require(action in READ and values is None, 'unexpected native action')
        url = BASE + action + ('?' + urllib.parse.urlencode(query) if query else '')
        headers = {'Accept': 'application/json', 'X-Authenticator': 'basic', 'X-Role': 'root',
                   'X-Data-Source': 'main', 'X-Locale': 'en-US', 'Authorization': 'Bearer ' + self.root}
        body = None
        if values is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(values, allow_nan=False, separators=(',', ':')).encode('ascii')
        request = urllib.request.Request(url, method='GET' if body is None else 'POST', data=body, headers=headers)
        try:
            try:
                response = self.opener.open(request, timeout=15)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                require(response.status == expected, 'unexpected HTTP status for ' + action + '; no retry')
                require(response.geturl() == url and len(response.headers.get_all('Content-Type', [])) == 1
                        and response.headers.get_content_type() == 'application/json'
                        and not any(field in response.headers for field in ('Location', 'Content-Disposition')),
                        'unexpected native response address or media; no retry')
                raw = response.read(LIMIT + 1)
        except (OSError, http.client.HTTPException):
            raise ValueError('Native representation RESTRICT: response not observed; no retry') from None
        return private_json(raw)


def data_object(payload):
    require(payload.keys() == {'data'} and isinstance(payload['data'], dict), 'unexpected record envelope')
    return payload['data']


def stored_metadata(api):
    saved = data_object(api.request(METADATA, query={'filterByTk': PERIODS, 'appends': 'fields'}))
    fields = saved.get('fields')
    require(saved.get('name') == PERIODS and isinstance(fields, list)
            and all(isinstance(f, dict) and type(f.get('name')) is str for f in fields),
            'missing stored representation field metadata')
    by_name = {f['name']: f for f in fields}
    require(len(by_name) == len(fields), 'duplicate stored field metadata')
    for name, foreign in (('person', 'personId'), ('representative', 'representativeId')):
        expected = {'collectionName': PERIODS, 'type': 'belongsTo', 'interface': 'm2o',
                    'target': PEOPLE, 'targetKey': 'id', 'foreignKey': foreign, 'onDelete': 'RESTRICT'}
        require(all(by_name.get(name, {}).get(k) == v for k, v in expected.items()),
                'wrong stored representation association')
    return by_name


def identity(key):
    # Stock also serializes existing small BIGINTs as JSON integers. Use the
    # canonical text only for indexing; preserve the original row exactly.
    # All fixture IDs and request selectors are exact strings above 2**53.
    if type(key) is int:
        require(0 < key < 2**53, 'unsafe numeric record ID')
        return str(key)
    require(type(key) is str and re.fullmatch(r'[1-9][0-9]{0,18}', key)
            and int(key) <= 2**63 - 1, 'missing, rounded or invalid record ID')
    return key


def inventory(api, collection, *, scope=None):
    query = {'page': 1, 'pageSize': SIZE, 'sort': 'id'}
    if scope is not None:
        query['filter'] = scope
    reply = api.request(collection + ':list', query=query)
    rows = reply.get('data')
    require(reply.keys() == {'data', 'meta'} and isinstance(rows, list) and len(rows) < SIZE
            and exact(reply['meta'], {'page': 1, 'pageSize': SIZE, 'count': len(rows), 'totalPage': int(bool(rows))}),
            'incomplete native inventory')
    indexed = {}
    for row in rows:
        key = identity(row.get('id') if isinstance(row, dict) else None)
        require(key not in indexed, 'duplicate record ID')
        if collection == PERIODS:
            for field in ('personId', 'representativeId'):
                require(field in row, 'missing representation link in the native inventory')
                if row[field] is not None:
                    identity(row[field])
        indexed[key] = row
    return indexed


def snapshot(api):
    return {'people': inventory(api, PEOPLE), 'periods': inventory(api, PERIODS)}


def matches(row, fields):
    return isinstance(row, dict) and all(row.get(k) == v for k, v in fields.items())


def create(api, collection, values):
    row = data_object(api.request(collection + ':create', values=values))
    require(matches(row, values), 'create did not acknowledge the exact fixture record')


def _exercise(api):
    fields_before = stored_metadata(api)
    before = snapshot(api)
    require(not NAMES.keys() & before['people'].keys() and EDGE not in before['periods']
            and not any(row.get('title') in NAMES.values() for row in before['people'].values())
            and not any(row.get('title') == HISTORY['title'] or row.get('personId') in NAMES
                        or row.get('representativeId') in NAMES for row in before['periods'].values()),
            'synthetic fixture already present or referenced')

    for key, name in NAMES.items():
        create(api, PEOPLE, {'id': key, 'title': name})
    create(api, PERIODS, HISTORY)

    saved = snapshot(api)
    people, periods = saved['people'], saved['periods']
    require(people.keys() == before['people'].keys() | NAMES.keys()
            and periods.keys() == before['periods'].keys() | {EDGE}
            and all(matches(people[key], {'id': key, 'title': name}) for key, name in NAMES.items())
            and matches(periods[EDGE], HISTORY)
            and exact(before, {'people': {k: v for k, v in people.items() if k not in NAMES},
                               'periods': {k: v for k, v in periods.items() if k != EDGE}}),
            'unverified exact fixture or changed unrelated rows')

    def restricted(query, stage):
        actual = api.request(DESTROY, query=query, expected=500)
        require(actual == {'errors': [{'message': 'RESTRICT'}]}, stage + ': not the exact stock RESTRICT')
        require(exact(snapshot(api), saved), stage + ': scoped records or history changed')

    restricted({'filterByTk': A}, 'represented person')
    restricted({'filterByTk': B}, 'representative')

    # In the pinned repository both candidates pass through beforeDestroy
    # hooks before the single bulk DELETE. Prove exact filter coverage, no
    # partial removal, and a separate successful delete of the unlinked row.
    scope = mixed_filter()
    require(exact(inventory(api, PEOPLE, scope=scope), {key: people[key] for key in (A, C)}),
            'mixed filter did not select both exact people')
    restricted({'filter': scope}, 'mixed selection')

    deleted = api.request(DESTROY, query={'filterByTk': C})
    require(deleted.keys() == {'data'} and type(deleted['data']) is int and deleted['data'] == 1,
            'unlinked namesake did not acknowledge exactly one deletion; no retry')
    require(exact(snapshot(api), {'people': {key: row for key, row in people.items() if key != C},
                                  'periods': periods}) and exact(stored_metadata(api), fields_before),
            'deletion did not preserve both linked people, complete history, and stored associations')


def exercise(native, root):
    # Same owned runner, exact HTTPS loopback and rotated certificate as the
    # surrounding stock ACL fixture. No new credentials or setup path.
    owned(native)
    _exercise(Api(native.opener, root))
    print('CORE-02: native RESTRICT protected both representation links and the mixed selection; only the unlinked namesake was deleted')
