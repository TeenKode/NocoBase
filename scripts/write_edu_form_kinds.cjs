'use strict';

// Private worker for the Python CLI. It loads the two libraries that stock
// NocoBase Community 2.2.53 bundles, not the plugin or application.
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');
const { PassThrough } = require('node:stream');
const { isDeepStrictEqual } = require('node:util');

function check(ok) {
  if (!ok) throw new Error('Unqualified workbook input, dependency, or result');
}

function pinned(dist, anchor, name, version, entry) {
  const loader = createRequire(path.join(dist, anchor));
  const root = path.join(dist, 'node_modules', name);
  const manifestPath = path.join(root, 'package.json');
  check(fs.realpathSync(root) === root && fs.realpathSync(manifestPath) === manifestPath);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const executable = path.join(root, entry);
  check(manifest.name === name && manifest.version === version &&
    fs.realpathSync(executable) === executable && fs.realpathSync(loader.resolve(name)) === executable);
  return loader(name);
}

async function main() {
  check(process.argv.length === 3 && process.version === 'v24.22.3');
  const plugin = fs.realpathSync(path.join(process.argv[2], 'node_modules/@nocobase/plugin-action-import'));
  const manifest = JSON.parse(fs.readFileSync(path.join(plugin, 'package.json'), 'utf8'));
  check(manifest.name === '@nocobase/plugin-action-import' && manifest.version === '2.2.53');
  const dist = fs.realpathSync(path.join(plugin, 'dist'));
  check(dist === path.join(plugin, 'dist'));
  const Excel = pinned(dist, 'server/services/template-creator.js', 'exceljs', '4.4.0', 'excel.js');
  const XLSX = pinned(dist, 'server/actions/import-xlsx.js', 'xlsx', '0.20.3', 'xlsx.js');
  const rows = JSON.parse(fs.readFileSync(0, 'utf8'));
  check(Array.isArray(rows) && rows.length >= 2 && rows.length <= 101 &&
    isDeepStrictEqual(rows[0], ['Код', 'Название']) &&
    rows.every(row => Array.isArray(row) && row.length === 2 &&
      row.every(value => typeof value === 'string' && value.length > 0 && value.trim() === value &&
        !/_x[0-9a-f]{4}_/i.test(value))));

  const stream = new PassThrough();
  const chunks = [];
  stream.on('data', chunk => chunks.push(chunk));
  const workbook = new Excel.stream.xlsx.WorkbookWriter({ stream, useStyles: true, useSharedStrings: false });
  const page = workbook.addWorksheet('Data', { properties: { defaultRowHeight: 20 } });
  page.columns = rows[0].map((header, index) => ({ key: 'c' + index, header }));
  page.getRow(1).font = { bold: true };
  page.getRow(1).commit();
  for (const row of rows.slice(1)) page.addRow(row).commit();
  page.commit();
  await workbook.commit();
  const bytes = Buffer.concat(chunks);
  check(bytes.length > 0 && bytes.length <= 128 * 1024);

  // Same read options as readImportWorkbook + XlsxImporter.getData for a
  // small import without an explainer row. No repair, coercion or fallback.
  const opened = XLSX.read(bytes, { type: 'buffer', sheetRows: 2001, cellDates: false });
  check(isDeepStrictEqual(opened.SheetNames, ['Data']) && opened.Workbook.Sheets.length === 1 &&
    opened.Workbook.Sheets[0].Hidden === 0);
  const sheet = opened.Sheets.Data;
  const restored = XLSX.utils.sheet_to_json(sheet, { header: 1, defval: null, blankrows: false });
  check(isDeepStrictEqual(restored, rows) && sheet['!ref'] === 'A1:B' + rows.length);
  const addresses = new Set();
  for (const [index, row] of rows.entries()) {
    for (const [column, value] of row.entries()) {
      const address = 'AB'[column] + (index + 1);
      addresses.add(address);
      const cell = sheet[address];
      check(cell?.t === 's' && cell.v === value && !('f' in cell) && !('F' in cell) && !('l' in cell));
    }
  }
  check(Object.keys(sheet).every(name => addresses.has(name) || name === '!ref' || name === '!margins'));
  process.stdout.write(bytes);
}

main().catch(() => { process.exitCode = 1; });
