"""Build only the hosted synthetic draft/form bindings and verify the fixed offline preview."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import period_restore_ci
import pre_as_of_ci as pre
import report_selection_ci as links
from report_versions_ci import DRAFTS, FORMS, query, rows


ROOT = Path(__file__).resolve().parents[1]
PACK = Path('examples/report-catalog/pre-cell-v1')
FILES = tuple(PACK / (name + '.json') for name in ('catalog', 'inventory', 'references'))
SCRIPTS = tuple(Path('scripts') / name for name in (
    'pre_report_cell.py', 'pre_report_cell.sql', 'pre_enrollment_as_of.py', 'pre_enrollment_as_of.sql',
    'report_catalog.py',
))
TITLE = 'Синтетическая форма PRE – проверка привязки'
FORM = {'formCode': 'INTERNAL-PRE-SYNTHETIC', 'formVersion': 'pre-cell-v1'}
START, END = '2026-12-30', '2027-01-01'
VERSIONS = dict(selected='9007199254741604', lookalike='9007199254741605', wrong_hash='9007199254741607',
                null_hash='9007199254741609', wrong_code='9007199254741611', wrong_version='9007199254741613')
DRAFT = dict(valid='9007199254741644', zero='9007199254741645', history='9007199254741647',
             period='9007199254741649', scope='9007199254741651', site='9007199254741653')
PAIRS = (
    ('valid', 'selected'), ('valid', 'wrong_hash'), ('valid', 'null_hash'), ('valid', 'wrong_code'),
    ('valid', 'wrong_version'), ('zero', 'lookalike'), ('history', 'selected'),
    ('period', 'selected'), ('scope', 'selected'), ('site', 'selected'),
)
# The preview before transfer must be 2, not 1 (only one occupied group then).
# The report-end date is still within the fixture year, so the refusal cannot
# come from reusing the enrollment tool's academic-year check.
CASES = (
    ('inclusive report start, two people in one group', 'valid', 'selected', START, 2),
    ('after native transfer', 'valid', 'selected', pre.DAY, 2),
    ('linked same-metadata version, qualified zero', 'zero', 'lookalike', pre.DAY, 0),
    ('missing history is not zero', 'history', 'selected', pre.DAY, 'missing_scoped_group_history'),
    ('valid row linked on different draft', 'valid', 'lookalike', pre.DAY, 'report_pair_not_linked'),
    ('same metadata not an implicit link', 'zero', 'selected', pre.DAY, 'report_pair_not_linked'),
    ('selected different digest', 'valid', 'wrong_hash', pre.DAY, 'report_version_mismatch'),
    ('selected null digest', 'valid', 'null_hash', pre.DAY, 'report_version_mismatch'),
    ('selected different code', 'valid', 'wrong_code', pre.DAY, 'report_version_mismatch'),
    ('selected different version', 'valid', 'wrong_version', pre.DAY, 'report_version_mismatch'),
    ('incomplete native report period', 'period', 'selected', pre.DAY, 'report_period_unverified'),
    ('absent native draft scope', 'scope', 'selected', pre.DAY, 'report_scope_unverified'),
    ('site is not a substitute for a department', 'site', 'selected', pre.DAY,
     'no_active_departments, no_known_scoped_groups, site_perimeter_not_supported'),
    ('before report start inside academic year', 'valid', 'selected', '2026-12-29', 'outside_report_period'),
    ('exclusive report end inside academic year', 'valid', 'selected', END, 'outside_report_period'),
    ('unknown explicit academic year', 'valid', 'selected', pre.DAY, 'unverified_academic_year', pre.MISSING_ID),
)


def catalog_digest():
    # This independent public validator command produces the digest that is
    # stored by the fixture. The preview has a separate hard pin and semantic gate.
    try:
        proc = subprocess.run([sys.executable, '-B', str(ROOT / SCRIPTS[-1]), *(str(ROOT / f) for f in FILES)],
                              capture_output=True, timeout=15, check=True)
        summary = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError('PRE report fixture catalog did not validate') from None
    raw_digest = hashlib.sha256((ROOT / FILES[0]).read_bytes()).hexdigest()
    if (proc.stderr or not isinstance(summary, dict)
            or any(summary.get(key) != value for key, value in FORM.items())
            or tuple(summary.get(k) for k in ('inventoryKind', 'total', 'applicable', 'catalogSha256'))
            != ('synthetic', 1, 1, raw_digest)):
        raise ValueError('Unexpected synthetic PRE report fixture catalog')
    return raw_digest


def seed(call, root):
    """Run after the existing HTTPS native REPORT and ACL tests; no role changes."""
    digest = catalog_digest()
    # Prove the explicit fixture identities aren't already present before any
    # create, and that the underlying PRE scopes genuinely preexist.
    for resource, ids in ((FORMS, VERSIONS), (DRAFTS, DRAFT)):
        if rows(call, root, resource, **query(id={'$in': list(ids.values())})):
            raise ValueError('Synthetic PRE report fixture is not fresh')
    scopes = {}
    for kind in ('valid', 'zero', 'missing-history', 'site-only'):
        result = rows(call, root, 'schoolReportingScopes', **query(code=pre.PREFIX + kind))
        if len(result) != 1 or result[0].get('code') != pre.PREFIX + kind:
            raise ValueError('Missing native PRE report fixture scope')
        scopes[kind] = links.exact_id(result[0])

    def create(resource, **values):
        saved = links.create(call, root, resource, **values)
        for key, wanted in values.items():
            actual = saved.get(key)
            if key in ('id', 'periodId', 'scopeId', 'draftId', 'formDefinitionId') and wanted is not None:
                actual = links.id_text(actual)
            if key not in saved or actual != wanted:
                raise ValueError('Unexpected exact native PRE report fixture readback')
        return links.exact_id(saved)

    period = create('schoolReportPeriods', title='Синтетический период предпросмотра PRE',
                    startsOn=START, endsBefore=END)
    incomplete = create('schoolReportPeriods', title='Неполный синтетический период предпросмотра PRE',
                        startsOn=START, endsBefore=None)
    wrong_digest = ('0' if digest[0] != '0' else '1') + digest[1:]
    for kind, form_id in VERSIONS.items():
        metadata = dict(FORM, title=TITLE, catalogSha256=digest)
        metadata.update({
            'wrong_hash': {'catalogSha256': wrong_digest},
            'null_hash': {'catalogSha256': None},
            'wrong_code': {'formCode': FORM['formCode'].lower()},
            'wrong_version': {'formVersion': FORM['formVersion'] + '-other'},
        }.get(kind, {}))
        create(FORMS, id=form_id, **metadata)
    for kind, report_id in DRAFT.items():
        scope_kind = {'history': 'missing-history', 'site': 'site-only', 'zero': 'zero'}.get(kind, 'valid')
        create(DRAFTS, id=report_id, title='Синтетический черновик предпросмотра PRE',
               definitionVersion='Свободный текст, не версия макета', periodId=incomplete if kind == 'period' else period,
               scopeId=None if kind == 'scope' else scopes[scope_kind])
    for draft, version in PAIRS:
        create(links.REPORT_SELECTIONS, title='Синтетическая ссылка для предпросмотра PRE',
               draftId=DRAFT[draft], formDefinitionId=VERSIONS[version])
    observed = rows(call, root, links.REPORT_SELECTIONS, **query(draftId={'$in': list(DRAFT.values())}))
    expected = {(DRAFT[draft], VERSIONS[version]) for draft, version in PAIRS}
    if len(observed) != len(expected) or {(
            links.id_text(row.get('draftId')), links.id_text(row.get('formDefinitionId')))
            for row in observed} != expected:
        raise ValueError('Native PRE report fixture links did not read back exactly')
    print('PRE report cell: separate synthetic drafts, explicit exact-version links and lookalikes saved', flush=True)


def case_arguments(database, year, case):
    _, draft, version, day, _, *alternate_year = case
    return ['--verified-synthetic-restore', '--snapshot-db', database,
            '--draft-id', DRAFT[draft], '--form-definition-id', VERSIONS[version],
            '--year-id', alternate_year[0] if alternate_year else year, '--observed-on', day]


def expected_result(want, digest, query_digest):
    if isinstance(want, str):
        return 1, '', f'PRE report preview unavailable: {want}\n'
    expected = {'basis': 'internal-synthetic-pre-cell-preview-v1', **FORM,
                'section': 'PRE', 'rowCode': 'ENROLLED', 'columnCode': 'ACTUAL',
                'catalogSha256': digest, 'publicPreQuerySha256': query_digest, 'value': want}
    return 0, json.dumps(expected, sort_keys=True) + '\n', ''


def verify_restored(pg, source, target):
    if (os.geteuid() != 0 or (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            != ('true', 'github-hosted') or source != period_restore_ci.SOURCE
            or not period_restore_ci.RESTORED.fullmatch(target)):
        raise ValueError('Expected the verified hosted synthetic PRE report restore')
    from report_snapshot_ci import await_restore_idle

    year = links.id_text(pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', target, '-c',
                           f"""SELECT id FROM ONLY public."schoolAcademicYears" WHERE title='{pre.YEAR}'""")
                         .strip().decode('ascii'))
    digest = catalog_digest()
    query_digest = hashlib.sha256((ROOT / SCRIPTS[3]).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix='pre-report-cell-ci-', dir='/tmp') as path:
        stage = Path(path)
        stage.chmod(0o755)
        for relative in (*SCRIPTS, *FILES):
            destination = stage / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            for directory in destination.relative_to(stage).parents:
                (stage / directory).chmod(0o755)
            shutil.copyfile(ROOT / relative, destination)
            destination.chmod(0o644)
        for case in CASES:
            await_restore_idle(pg, target)
            command = ['runuser', '-u', 'postgres', '--', '/usr/bin/python3', '-B', str(stage / SCRIPTS[0]),
                       *case_arguments(target, year, case)]
            proc = subprocess.run(command, cwd=stage, capture_output=True, text=True, timeout=45, check=False)
            if (proc.returncode, proc.stdout, proc.stderr) != expected_result(case[4], digest, query_digest):
                raise ValueError('Unexpected native PRE report preview: ' + case[0])
    print('PRE report cell: exact linked version, count 2, qualified zero and empty-output refusals on verified restore',
          flush=True)
