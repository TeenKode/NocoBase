"""One actual import of the operator CLI's exact output in the existing .49 fixture."""
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

import form_kind_import_ci as stock


PREPARER = Path(__file__).resolve().parents[1] / 'scripts' / 'prepare_edu_form_kinds.py'
NEW = (('00000050071203', 'Синтетический вид подготовки: первый'),
       ('9007199254775501', 'Синтетический вид; "второй"'))
FORMAT = 'school-education-form-kind-inventory-v1'
COUNT = 'SELECT count(*) FROM ONLY public."schoolEducationFormKinds";'
DETERMINISTIC = f"""SELECT EXISTS (
  SELECT 1 FROM pg_catalog.pg_index i
  JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attname = 'code'
  JOIN pg_catalog.pg_collation c ON c.oid = i.indcollation[0] AND c.collisdeterministic
  JOIN pg_catalog.pg_opclass op ON op.oid = i.indclass[0]
  JOIN pg_catalog.pg_namespace ns ON ns.oid = op.opcnamespace AND ns.nspname = 'pg_catalog'
  JOIN pg_catalog.pg_am am ON am.oid = op.opcmethod AND am.amname = 'btree'
  WHERE i.indrelid = 'public."{stock.COLLECTION}"'::regclass AND i.indisvalid AND i.indisready
    AND i.indisunique AND i.indimmediate AND i.indnatts = 1 AND i.indkey[0] = a.attnum
    AND i.indpred IS NULL AND i.indexprs IS NULL AND a.attcollation = c.oid AND op.opcname = 'text_ops'
);"""


def one_package(prior, node, app, env, layout, query):
    # This inventory comes from the actual closed, admitted synthetic table,
    # not the CSV under test or a claimed count derived from its row list.
    observed = stock.document(query(stock.STATE))
    total = query(COUNT)
    stock.require(observed == prior and isinstance(observed, list) and 0 < len(observed) <= 5
                  and total == str(len(observed)).encode('ascii') and query(DETERMINISTIC) == b't',
                  'preparation lacks the complete deterministic native catalog')
    pairs = tuple((row.get('code'), row.get('title')) for row in prior if isinstance(row, dict))
    old = stock.dictionary_rows(prior, pairs)
    stock.require(not old.keys() & {code for code, _ in NEW}, 'prepared case must start with new codes')
    inventory = {'format': FORMAT, 'collection': stock.COLLECTION, 'dataSource': 'main',
                 'capturedAtUtc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                 'complete': True, 'totalCount': int(total),
                 'rows': [dict(zip(stock.FIELDS, row, strict=True)) for row in pairs]}

    with tempfile.TemporaryDirectory(prefix='edu-form-prep-', dir=app.parent) as temporary:
        private = Path(temporary)
        source = private / 'synthetic.csv'
        baseline = private / 'inventory.json'
        destination = private / 'prepared.xlsx'
        cmd = [sys.executable, '-B', str(PREPARER), '--csv', str(source), '--inventory', str(baseline),
               '--app', str(app), '--output', str(destination), '--reviewed-complete-catalog']
        runner_env = {'PATH': str(Path(node).parent) + ':' + env['PATH'], 'LANG': 'C.UTF-8', 'TZ': 'UTC'}

        def run(rows, manifest):
            with source.open('w', encoding='utf-8-sig', newline='') as stream:
                csv.writer(stream, delimiter=';').writerows([stock.HEADERS, *rows])
            baseline.write_text(json.dumps(manifest), encoding='utf-8')
            return subprocess.run(cmd, cwd=private, env=runner_env, capture_output=True, timeout=35, check=False)

        for rows, manifest, blocker in (
            ((NEW[0], NEW[0]), inventory, b'duplicate_csv_code'),
            ((NEW[0], pairs[0]), inventory, b'code_already_in_inventory'),
            (NEW, {**inventory, 'totalCount': int(total) + 1}, b'incomplete_catalog_inventory'),
            ((NEW[0], (NEW[1][0], 'Синтетический pre_X0042_post')), inventory, b'reserved_excel_escape'),
        ):
            refusal = run(rows, manifest)
            stock.require((refusal.returncode, refusal.stdout, refusal.stderr) ==
                          (1, b'', b'EDU XLSX preparation refused: ' + blocker + b'\n')
                          and {path.name for path in private.iterdir()} == {source.name, baseline.name}
                          and stock.document(query(stock.STATE)) == prior,
                          'invalid preparation left output or changed the native catalog')
            stock.empty_tmp(layout)

        prepared = run(NEW, inventory)
        stock.require(prepared.returncode == 0 and not prepared.stderr
                      and {path.name for path in private.iterdir()} == {source.name, baseline.name, destination.name},
                      'operator command did not produce one qualified workbook')
        info = destination.lstat()
        stock.require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
                      and info.st_uid == os.geteuid() and info.st_nlink == 1 and 0 < info.st_size <= 128 * 1024,
                      'unexpected prepared workbook file')
        blob = destination.read_bytes()
        receipt = stock.document(prepared.stdout, 1024)
        stock.require(isinstance(receipt, dict) and receipt.keys() == {'preparedRows', 'reviewedInventoryRows', 'xlsxSha256'}
                      and type(receipt['preparedRows']) is int and receipt['preparedRows'] == len(NEW)
                      and type(receipt['reviewedInventoryRows']) is int and receipt['reviewedInventoryRows'] == len(old)
                      and receipt['xlsxSha256'] == hashlib.sha256(blob).hexdigest()
                      and stock.document(query(stock.STATE)) == prior,
                      'prepared bytes or still-unchanged catalog do not match the receipt')
        # The existing strict OOXML checks then put those very bytes in the
        # stock multipart request. No regeneration or replay of this file.
        return stock.literal_multipart(blob, (stock.HEADERS, *NEW)), old, pairs


def exercise(client, root, prior, node, app, env, layout, query):
    stock.require(client.base == stock.ENDPOINT and root.get('role') == 'root', 'not the existing native import fixture')
    body, old, pairs = one_package(prior, node, app, env, layout, query)
    stock.empty_tmp(layout)
    result = stock.upload(client, body, root)
    stock.check_reply(*result, 'success', tokens=(root['token'],))
    stock.empty_tmp(layout)
    after = stock.dictionary_rows(stock.document(query(stock.STATE)), (*pairs, *NEW))
    stock.require(all(after[code] == row for code, row in old.items()), 'prepared import changed existing dictionary rows')
    for code, title in NEW:
        selected = stock.key(after[code])
        found = client.api(stock.COLLECTION + ':get', **root, query={'filterByTk': selected})
        identity = found.get('id') if isinstance(found, dict) else None
        stock.require((type(identity) is str or type(identity) is int and identity < 2**53)
                      and stock.key(found) == selected and found.get('code') == code and found.get('title') == title,
                      'prepared import did not preserve an exact string or stored ID')
    print('EDU XLSX preparation: offline refusals made no artifacts; exact prepared bytes imported once, literal strings and prior rows preserved',
          flush=True)
