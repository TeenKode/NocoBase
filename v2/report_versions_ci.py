"""Native synthetic acceptance for adding form-version metadata, not report calculation."""
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys

from domain_period_inventory import REPORT_SELECTIONS
from period_model_reapply_ci import load_module

FORMS = 'schoolReportFormVersions'
DRAFTS = 'schoolReportDrafts'
FORM_DATA = {'title': 'Синтетическая версия (CI)', 'formCode': 'INTERNAL-SYNTHETIC', 'formVersion': 'demo-v1'}
OLD_TITLE = 'Синтетический черновик до bootstrap'
OLD_VERSION = 'demo-v1'
OLD_NOTE = 'Существующая заметка (CI)'
RAW_VERSION = '  Выпуск    до миграции / CI  '
RAW_TITLE = 'Другой черновик до bootstrap'
EXPECTED_DENIAL = (401, 403)
CASE_REJECTION = (400, 422, 500)  # Exact data postcondition is also required.
HERE = Path(__file__).resolve().parent
OLD_DRAFT = (DRAFTS, 'Черновики отчётов', [('definitionVersion', 'Версия определения', 'input')],
             [('period', 'Период', 'schoolReportPeriods'), ('scope', 'Периметр', 'schoolReportingScopes')])
ROLE_NAMES = ('admin', 'member')


def query(**filters):
    return {'filter': json.dumps(filters), 'pageSize': 100}


def key(row):
    value = row.get('id')
    if not isinstance(value, (str, int)) or isinstance(value, bool) or not str(value).isdigit():
        raise ValueError('Synthetic record lacks native identity')
    return str(value)


def get(call, token, collection, record_id):
    row = call(collection + ':get', token=token, query={'filterByTk': record_id})
    if not isinstance(row, dict) or key(row) != record_id:
        raise ValueError('Synthetic record did not round-trip')
    return row


def rows(call, token, resource, **kwargs):
    result = call(resource + ':list', token=token, query=kwargs or {'pageSize': 100})
    if not isinstance(result, list) or len(result) >= 100:
        raise ValueError('Unexpected or incomplete synthetic list')
    return result


def acl_snapshot(call, root, role, *, exclude=()):
    resources = rows(call, root, f'roles/{role}/resources', pageSize=100, appends='actions')
    included = [r for r in resources if r['name'] not in exclude]
    built_in = rows(call, root, 'roles', **query(name=role))
    if len(built_in) != 1 or built_in[0]['name'] != role:
        raise ValueError('Missing built-in NocoBase role')
    return (built_in[0]['strategy'], {str(r['id']): r for r in included})


def legacy_then_bootstrap(call, root, api, model, bootstrap):
    """Use the old native payload first; updating the current payload twice isn't an upgrade."""
    if rows(call, root, 'collections', **query(name=FORMS)) or rows(call, root, 'collections', **query(name=DRAFTS)):
        raise ValueError('REPORT upgrade fixture was not fresh')
    if rows(call, root, 'collections', **query(name=REPORT_SELECTIONS)):
        raise ValueError('Upgrade fixture unexpectedly already has the report bridge')
    prereqs = {'schoolOrganizations', 'schoolReportingScopes', 'schoolReportPeriods', FORMS}
    for entry in model.REGISTRIES:
        if entry[0] in prereqs:
            definition = model.collection(*entry)
            model.verify_collection(definition, api.call('collections:apply', definition))
    model.configure_report_defaults(api, FORMS)
    prior_form = key(call(FORMS + ':create', token=root, values=dict(FORM_DATA, title='Версия из прежнего bootstrap (CI)'),
                          expected=(200, 201)))
    form_before = get(call, root, FORMS, prior_form)
    draft = model.collection(*OLD_DRAFT)
    model.verify_collection(draft, api.call('collections:apply', draft))
    # Simulate an operator field using the same native API, not SQL that
    # bypasses application metadata. The product payload never owns it.
    draft['fields'].append({'name': 'legacyNote', 'title': 'Синтетическое локальное поле', 'interface': 'input'})
    model.verify_collection(draft, api.call('collections:apply', draft))
    blueprint = model.page(DRAFTS, OLD_DRAFT[1], ['title', 'definitionVersion', 'legacyNote'], None)
    page = api.call('flowSurfaces:applyBlueprint', blueprint)
    page_id = page['data']['target']['pageSchemaUid']
    surface_params = {'pageSchemaUid': page_id}
    old_surface = api.call('flowSurfaces:get', **surface_params)['data']
    if not isinstance(old_surface, dict) or not old_surface.get('tree'):
        raise ValueError('Missing original native draft page')

    scope = key(call('schoolReportingScopes:create', token=root, values={'title': 'Синтетический периметр (CI)'},
                     expected=(200, 201)))
    period = key(call('schoolReportPeriods:create', token=root,
                      values={'title': 'Синтетический период (CI)', 'startsOn': '2027-01-01', 'endsBefore': '2027-02-01'},
                      expected=(200, 201)))
    values = {'title': OLD_TITLE, 'definitionVersion': OLD_VERSION, 'legacyNote': OLD_NOTE,
              'periodId': period, 'scopeId': scope}
    old_id = key(call(DRAFTS + ':create', token=root, values=values, expected=(200, 201)))
    before = get(call, root, DRAFTS, old_id)
    if any(str(before[name]) != wanted for name, wanted in values.items()):
        raise ValueError('Legacy report draft fixture did not save its original values')
    raw_id = key(call(DRAFTS + ':create', token=root, expected=(200, 201),
                      values=dict(values, title=RAW_TITLE, definitionVersion=RAW_VERSION)))
    raw = get(call, root, DRAFTS, raw_id)
    if raw['definitionVersion'] != RAW_VERSION:
        raise ValueError('Legacy raw-text fixture was normalized before upgrade')
    # Preserve a real, nonempty earlier permission for another school
    # resource, not just equal empty snapshots.
    api.call('roles:applyDataPermissions', {'dataSourceKey': 'main', 'resources': [{
        'name': DRAFTS, 'usingActionsConfig': True,
        'actions': [{'name': 'view', 'fields': ['id', 'title']}],
    }]}, filterByTk='member')
    policies = {role: acl_snapshot(call, root, role, exclude=(REPORT_SELECTIONS,)) for role in ROLE_NAMES}
    if not any(row['name'] == DRAFTS and row['actions'] for row in policies['member'][1].values()):
        raise ValueError('Missing positive preservation control for prior school permissions')
    bootstrap()

    if before != get(call, root, DRAFTS, old_id) or raw != get(call, root, DRAFTS, raw_id):
        raise ValueError('Current bootstrap rewrote existing report draft')
    if old_surface != api.call('flowSurfaces:get', **surface_params)['data']:
        raise ValueError('Current bootstrap replaced existing report page')
    for role in ROLE_NAMES:
        if acl_snapshot(call, root, role, exclude=(REPORT_SELECTIONS,)) != policies[role]:
            raise ValueError('Bootstrap changed unrelated role permissions')
    if (form_before != get(call, root, FORMS, prior_form)
            or rows(call, root, REPORT_SELECTIONS)):
        raise ValueError('Bootstrap rewrote metadata or inferred a report bridge row')
    print('REPORT: old draft, form metadata, IDs, period/scope, free text, custom field and page preserved; no inferred links')


def exercise(call, root):
    """Real HTTPS acceptance after native session reapply, with actual built-in role users."""
    old, = rows(call, root, DRAFTS, **query(title=OLD_TITLE))
    raw, = rows(call, root, DRAFTS, **query(title=RAW_TITLE))
    if raw['definitionVersion'] != RAW_VERSION:
        raise ValueError('Session bootstrap rewrote unnormalized legacy text')
    if old['definitionVersion'] != OLD_VERSION or old['legacyNote'] != OLD_NOTE:
        raise ValueError('Session bootstrap discarded the legacy draft')
    get(call, root, 'schoolReportPeriods', str(old['periodId']))
    get(call, root, 'schoolReportingScopes', str(old['scopeId']))

    sample = HERE.parent / 'examples' / 'report-catalog' / 'catalog.json'
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    # Use the real REP-02 entry point to confirm the exact bytes are one
    # successful catalog, not a hand-written placeholder digest.
    inputs = [sample, sample.with_name('inventory.json'), sample.with_name('references.json')]
    checked = subprocess.run([sys.executable, str(HERE.parent / 'scripts' / 'report_catalog.py'), *map(str, inputs)],
                             check=True, capture_output=True, timeout=15)
    evidence = json.loads(checked.stdout)
    if (evidence['catalogSha256'] != digest or evidence['formCode'] != FORM_DATA['formCode']
            or evidence['formVersion'] != FORM_DATA['formVersion']):
        raise ValueError('Unexpected REP-02 catalog evidence')

    verified = key(call(FORMS + ':create', token=root, values=dict(FORM_DATA, catalogSha256=digest),
                        expected=(200, 201)))
    duplicate = key(call(FORMS + ':create', token=root, values=dict(FORM_DATA), expected=(200, 201)))
    if duplicate == verified:
        raise ValueError('Native catalog rows were merged by code/version or title')
    query_id = {'filterByTk': verified}
    saved = get(call, root, FORMS, verified)
    if any(saved[k] != v for k, v in FORM_DATA.items()) or saved['catalogSha256'] != digest:
        raise ValueError('Failed to preserve native form identity and exact SHA-256')
    if get(call, root, FORMS, duplicate).get('catalogSha256') not in ('', None):
        raise ValueError('Omitted digest was implicitly inferred')
    for optional in ('', None):
        call(FORMS + ':update', token=root, query={'filterByTk': duplicate}, values={'catalogSha256': optional})
        if get(call, root, FORMS, duplicate).get('catalogSha256') not in ('', None):
            raise ValueError('Native optional digest did not remain absent')

    before = {key(r): r for r in rows(call, root, FORMS)}

    def unchanged():
        if ({key(r): r for r in rows(call, root, FORMS)} != before
                or any(get(call, root, DRAFTS, key(draft)) != draft for draft in (old, raw))):
            raise ValueError('Rejected request or metadata edit changed saved native records')

    invalid = [('catalogSha256', d) for d in ('a'*63, 'a'*65, 'A'*64, 'g'*64, 'a'*30+' '+'a'*33, 'a'*64+'\n')]
    invalid += [(name, value) for name in ('title', 'formCode', 'formVersion') for value in ('', ' \t ', None)]
    for field, value in invalid:
        call(FORMS + ':create', token=root, values=dict(FORM_DATA, **{field: value}), expected=CASE_REJECTION)
        unchanged()
        call(FORMS + ':update', token=root, query=query_id, values={field: value}, expected=CASE_REJECTION)
        unchanged()

    accounts = {}
    for role in ROLE_NAMES:
        resources = rows(call, root, f'roles/{role}/resources', appends='actions', **query(name=FORMS, dataSourceKey='main'))
        if (len(resources) != 1 or resources[0]['usingActionsConfig'] is not True or resources[0]['actions'] != []):
            raise ValueError('Missing per-resource deny for built-in role')
        account, password = 'report_form_ci_' + role, secrets.token_hex(32)
        user = call('users:create', token=root, values={'username': account, 'nickname': 'Роль REPORT (CI) ' + role,
                    'email': account + '@example.test', 'password': password, 'roles': [role]}, expected=(200, 201))
        assigned = rows(call, root, f'users/{key(user)}/roles')
        if [r['name'] for r in assigned] != [role]:
            raise ValueError('The synthetic account did not receive exactly the intended role')
        token = call('auth:signIn', values={'account': account, 'password': password})['token']
        effective = call('roles:check', token=token, role=role)
        if effective['role'] != role or effective['allowAll'] is not False:
            raise ValueError('Native role negative control must have a valid non-root session')
        if role == 'member':
            own_draft_policy = call(DRAFTS + ':get', token=token, role=role, query={'filterByTk': key(old)})
            if (key(own_draft_policy) != key(old) or own_draft_policy['title'] != OLD_TITLE
                    or 'definitionVersion' in own_draft_policy or 'catalogSha256' in own_draft_policy):
                raise ValueError('Existing draft permission changed')
        accounts[role] = token
        actions = (
            ('list', {'query': query(formVersion=FORM_DATA['formVersion'])}),
            ('get', {'query': query_id}),
            ('create', {'values': FORM_DATA}),
            ('update', {'query': query_id, 'values': {'title': 'Запрещённое изменение (CI)'}}),
            ('destroy', {'query': query_id, 'post': True}),
            ('export', {'post': True}),
        )
        for action, kwargs in actions:
            call(FORMS + ':' + action, role=role, token=token, expected=EXPECTED_DENIAL, **kwargs)
            unchanged()
    print('REPORT: native form-version metadata, exact catalog digest, legacy draft and built-in data denials verified')
    return accounts


def main():
    native = load_module('report_native_api', 'test-native-api.py')
    if native.BASE != 'https://127.0.0.1:18443/api/' or not native.CA:
        raise ValueError('REPORT bootstrap requires the disposable TLS fixture')
    model = load_module('report_school_model', 'school-model.py')
    api = model.Api('127.0.0.1', 18443, native.CA, None, synthetic=True)
    command = [sys.executable, str(HERE / 'school-model.py'), '--host', '127.0.0.1', '--port', '18443',
               '--ca', native.CA, '--synthetic-ci']
    legacy_then_bootstrap(native.call, api.token, api, model, lambda: subprocess.run(command, check=True, timeout=300))


if __name__ == '__main__':
    main()
