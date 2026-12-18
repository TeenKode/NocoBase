"""Run the public .61 command on the already verified synthetic native restore."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

import period_restore_ci
import pre_report_cell_ci as previous
from report_snapshot_ci import await_restore_idle


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import pre_review_xlsx as review  # From the same immutable checkout only.


RELATIVE_TEMPLATE = review.TEMPLATE.relative_to(ROOT)
DEPENDENCIES = (*previous.SCRIPTS, *previous.FILES, RELATIVE_TEMPLATE,
                Path('scripts/pre_review_xlsx.py'), Path('scripts/write_pre_review_template.cjs'),
                Path('scripts/prepare_edu_form_kinds.py'), Path('v2/check-pre-review-template.py'))
NODE = Path('/opt/hostedtoolcache/node/24.22.3/x64/bin/node')
SHEET = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
STAMP = {
    2: 'c353630338a4f368d28f7dda322588408bdff7f3702541893de606cb88e7a042',
    0: '8a37d799bafd02b1fc9abe6cce2196f730e0189392b523fd5da987056816fbc5',
}
LABELS = ['Синтетическая сверка, не 85‑К', 'Сверка PRE', 'Версия шаблона: 1',
          'Число зачисленных на выбранную дату, чел.']


def require(ok, message):
    if not ok:
        raise ValueError('PRE review XLSX: ' + message)


def runner_app():
    # Existing caller is in the original isolated smoke app. Do not accept a
    # caller-chosen app path in the hosted rehearsal or open runtime credentials.
    app = Path.cwd()
    require(app.name == 'app' and app.parent.parent == Path('/opt')
            and re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', app.parent.name)
            and app.resolve(strict=True) == app, 'unexpected native CI dependency location')
    require(NODE.resolve(strict=True) == NODE and NODE.is_file() and os.access(NODE, os.X_OK),
            'expected exact pre-installed Node24.22.3')
    return app


def inspect_artifact(path, value, owner):
    # Independent actual file check, not the ExcelJS engine or CLI receipt.
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size < 32768,
            'expected durable regular private XLSX')
    blob = path.read_bytes()
    require(hashlib.sha256(blob).hexdigest() == STAMP[value], 'unexpected fixed artifact digest')
    with zipfile.ZipFile(path) as saved, zipfile.ZipFile(ROOT / RELATIVE_TEMPLATE) as base:
        require(len(saved.namelist()) == len(base.namelist()) == 10
                and set(saved.namelist()) == set(base.namelist()) and saved.testzip() is None,
                'extra, duplicate or damaged workbook part')
        sheet_name = 'xl/worksheets/sheet1.xml'
        require(all(saved.read(name) == base.read(name) for name in saved.namelist() if name != sheet_name),
                'non-worksheet part changed')
        doc = ET.fromstring(saved.read('xl/workbook.xml'))
        tabs = doc.findall(SHEET + 'sheets/' + SHEET + 'sheet')
        require(len(tabs) == 1 and (tabs[0].get('name'), tabs[0].get('state')) == ('Сверка PRE', 'visible'),
                'expected one visible review sheet')
        strings = ET.fromstring(saved.read('xl/sharedStrings.xml'))
        require([el.text for el in strings.iter(SHEET + 't')] == LABELS, 'fixed warning or label missing')
        layout = ET.fromstring(saved.read(sheet_name))
        cells = list(layout.iter(SHEET + 'c'))
        require([el.get('r') for el in cells] == ['B2', 'C2', 'B3', 'B5', 'B6', 'C6']
                and cells[-1].get('t') is None and len(cells[-1]) == 1 and cells[-1][0].tag == SHEET + 'v'
                and cells[-1][0].text == str(value) and not list(layout.iter(SHEET + 'f'))
                and not list(layout.iter(SHEET + 'hyperlinks')), 'wrong typed cell or extra worksheet payload')
    return blob


def stage_code(work, *, tamper=False):
    work.mkdir(mode=0o755)
    work.chmod(0o755)
    for relative in DEPENDENCIES:
        path = work / relative
        path.parent.mkdir(exist_ok=True, parents=True)
        for folder in relative.parents:
            (work / folder).chmod(0o755)
        data = (ROOT / relative).read_bytes()
        if tamper and relative == RELATIVE_TEMPLATE:
            data = data[:-1] + bytes((data[-1] ^ 1,))
        with path.open('xb') as f:
            f.write(data)
        path.chmod(0o644)


def fixtures(pg, target, app, node, *, owner, parent, invoke):
    """Fixed scenarios; local component drives same function via a real private PG."""
    require(period_restore_ci.RESTORED.fullmatch(target), 'requires verified isolated restore')
    actual = pg('psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-d', target, '-c',
                f"""SELECT id FROM ONLY public."schoolAcademicYears" WHERE title='{previous.pre.YEAR}'""")
    year = previous.links.id_text(actual.strip().decode('ascii'))
    original_template = (ROOT / RELATIVE_TEMPLATE).read_bytes()
    original_libs = review.vendor(app)
    stage, altered, deps, private = (parent / name for name in ('checked', 'tampered', 'app', 'private'))
    stage_code(stage)
    stage_code(altered, tamper=True)
    for relative, contents in original_libs.items():
        chosen = deps / relative
        chosen.parent.mkdir(mode=0o755, exist_ok=True, parents=True)
        # Expose only the authenticated vendor files in this disposable stage,
        # never the original app, credentials or wider directory permissions.
        for folder in relative.parents:
            (deps / folder).chmod(0o755)
        chosen.write_bytes(contents)
        chosen.chmod(0o644)
    private.mkdir(mode=0o700)
    if os.geteuid() == 0:
        os.chown(private, owner.pw_uid, owner.pw_gid)
    require(private.stat().st_uid == owner.pw_uid and stat.S_IMODE(private.stat().st_mode) == 0o700,
            'wrong private output owner')
    # A shadow in otherwise ordinary PATH must not be selected. The
    # deliberately unauthorized executable can impersonate the version or
    # emit plausible workbook bytes; it must never be started in either case.
    fake_bin = parent / 'node-shadow'
    fake_bin.mkdir(mode=0o755)
    fake_bin.chmod(0o755)
    marker = private / 'unverified-node-executed'
    fake = fake_bin / 'node'
    fake.write_text('#!/bin/sh\n'
                    + ': > ' + shlex.quote(str(marker)) + '\n'
                    + 'if [ "$1" = "--version" ]; then printf "%s\\n" v24.22.3; exit 0; fi\n'
                    + 'exec /bin/cat ' + shlex.quote(str(stage / RELATIVE_TEMPLATE)) + '\n',
                    encoding='ascii')
    fake.chmod(0o755)
    rebuilt = invoke(['/usr/bin/python3', '-B', str(stage / 'v2/check-pre-review-template.py'),
                       '--app', str(deps), '--node', str(node)], cwd=stage, shadow=fake_bin)
    require((rebuilt.returncode, rebuilt.stdout, rebuilt.stderr) == (
            0, 'Fixed PRE review template reproduced byte for byte\n', ''),
            'cannot reproduce the stored fixed template')

    def run(case, filename, script=stage, binary=node):
        command = ['/usr/bin/python3', '-B', str(script / 'scripts/pre_review_xlsx.py'),
                   *previous.case_arguments(target, year, case), '--app', str(deps),
                   '--node', str(binary), '--output', str(private / filename)]
        return invoke(command, cwd=script, shadow=fake_bin)

    for index, number in ((0, 2), (2, 0)):
        filename = f'qualified-{number}.xlsx'
        proc = run(previous.CASES[index], filename)
        require((proc.returncode, proc.stderr) == (0, '') and 0 < len(proc.stdout) < 160,
                'qualified native PRE review refused')
        try:
            receipt = json.loads(proc.stdout)
        except ValueError:
            raise ValueError('PRE review XLSX: invalid output receipt') from None
        require(receipt == {'templateVersion': 1, 'xlsxSha256': STAMP[number]},
                'unexpected private digest receipt')
        inspect_artifact(private / filename, number, owner.pw_uid)

    settled = inspect_artifact(private / 'qualified-2.xlsx', 2, owner.pw_uid)
    again = run(previous.CASES[0], 'qualified-2.xlsx')
    require((again.returncode, again.stdout, again.stderr) == (1, '', review.PREFIX + 'output_exists\n')
            and inspect_artifact(private / 'qualified-2.xlsx', 2, owner.pw_uid) == settled,
            'existing destination was changed')

    for number, index in enumerate((3, 4, 6)):
        name = f'refused-{number}.xlsx'
        refused = run(previous.CASES[index], name)
        require((refused.returncode, refused.stdout, refused.stderr) == (
                1, '', review.PREFIX + 'pre_cell_unavailable\n'), 'indeterminate .56 case did not refuse')
        require(not (private / name).exists(), 'refusal left a workbook')
    tampered = run(previous.CASES[0], 'tampered.xlsx', script=altered)
    require((tampered.returncode, tampered.stdout, tampered.stderr) == (
            1, '', review.PREFIX + 'pinned_template_mismatch\n'), 'tampered template was not refused')
    imposter = run(previous.CASES[0], 'untrusted.xlsx', binary=fake)
    require((imposter.returncode, imposter.stdout, imposter.stderr) == (
            1, '', review.PREFIX + 'pinned_node_mismatch\n')
            and not marker.exists(), 'untrusted Node ran or was not rejected')
    require({file.name for file in private.iterdir()} == {'qualified-2.xlsx', 'qualified-0.xlsx'},
            'a refusal left staged or published output')
    require((stage / RELATIVE_TEMPLATE).read_bytes() == original_template
            and (ROOT / RELATIVE_TEMPLATE).read_bytes() == original_template
            and review.vendor(app) == original_libs, 'template or installed stock dependency changed')
    print('PRE review XLSX: exact numeric 2 and 0, private no-replace output, and no artifact for unlinked/history/digest/template refusals',
          flush=True)
    print('PRE review XLSX: PATH and explicit imposter Node never executed; sealed signed-runtime bytes witnessed',
          flush=True)


def verify_restored(pg, source, target):
    require(os.geteuid() == 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
            == ('true', 'github-hosted') and source == period_restore_ci.SOURCE
            and period_restore_ci.RESTORED.fullmatch(target), 'outside owned hosted restore')
    app = runner_app()
    who = pwd.getpwnam('postgres')

    def invoke(command, *, cwd, shadow):
        await_restore_idle(pg, target)
        return subprocess.run(['runuser', '-u', 'postgres', '--', '/usr/bin/env', '-i',
                               f'PATH={shadow}:/usr/bin:/bin', 'LANG=C.UTF-8', *command],
                              cwd=cwd, capture_output=True, text=True, timeout=60, check=False)

    with tempfile.TemporaryDirectory(prefix='pre-review-xlsx-ci-', dir='/tmp') as folder:
        path = Path(folder)
        path.chmod(0o755)
        fixtures(pg, target, app, NODE, owner=who, parent=path, invoke=invoke)
