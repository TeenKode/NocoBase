'use strict';

// Private, fixed PRE template worker. No package resolver, app session,
// database identifiers, configurable layout, or output filename.
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');

const BUNDLE_SIZE = 947702;
const BUNDLE_SHA = '7e49da68588e250dbb8bba190d2caa8ab3787cc0284bda1d8b2f805c4df742c9';
const TEMPLATE_SHA = 'f3ce95fa1bf0fd8bae12e24b6fd9b25341f5778cb3a71d2fb951b9df28486d43';
const XLSX_MAX = 32768;
const CREATE_FIXED_FIXTURE = 0xffffffff;
const MAX_COUNT = 2147483647;
const SHEET = 'Сверка PRE';
const VALUE_CELL = 'C6';

function requireExact(ok) {
  if (!ok) throw new Error('Rejected fixed PRE template input');
}

function sha(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function input() {
  const intake = Buffer.alloc(8 + BUNDLE_SIZE + XLSX_MAX + 1);
  let read = 0;
  while (read < intake.length) {
    const next = fs.readSync(0, intake, read, intake.length - read, null);
    if (next === 0) break;
    read += next;
  }
  requireExact(read >= 8 + BUNDLE_SIZE && read < intake.length);
  const value = intake.readUInt32BE(0), size = intake.readUInt32BE(4);
  requireExact(read === 8 + BUNDLE_SIZE + size);
  const bundle = intake.subarray(8, 8 + BUNDLE_SIZE);
  const template = intake.subarray(8 + BUNDLE_SIZE, read);
  requireExact(sha(bundle) === BUNDLE_SHA);
  requireExact(value === CREATE_FIXED_FIXTURE ? size === 0 :
    value <= MAX_COUNT && size > 0 && sha(template) === TEMPLATE_SHA);
  return {value, bundle, template};
}

function exceljs(bundle) {
  // The stock plugin-import package ships this exact self-contained 4.4.0
  // distribution. Loading only its verified bytes avoids transitive module
  // resolution and ambient path/loader overrides completely.
  const stock = {exports: {}};
  const context = vm.createContext({module: stock, exports: stock.exports, Date, Uint8Array,
    ArrayBuffer, TextEncoder, TextDecoder, setTimeout, clearTimeout, setImmediate, clearImmediate});
  new vm.Script(bundle.toString('utf8'), {filename: 'verified-stock-exceljs.js'})
    .runInContext(context, {timeout: 6000});
  requireExact(typeof stock.exports.Workbook === 'function');
  return stock.exports;
}

function blank(workbook) {
  workbook.creator = 'PRE';
  workbook.lastModifiedBy = 'PRE';
  workbook.created = new Date('2026-01-01T00:00:00Z');
  workbook.modified = new Date('2026-01-01T00:00:00Z');
  workbook.properties.date1904 = false;
  const sheet = workbook.addWorksheet(SHEET, {
    state: 'visible', views: [{showGridLines: false, zoomScale: 100, zoomScaleNormal: 100}],
    properties: {defaultRowHeight: 14},
    pageSetup: {paperSize: 9, orientation: 'landscape', fitToPage: true, fitToWidth: 1,
      fitToHeight: 1, firstPageNumber: 1, copies: 1,
      margins: {left: 0.25, right: 0.25, top: 0.25, bottom: 0.25, header: 0, footer: 0}}
  });
  sheet.getColumn('A').width = 2.83;
  sheet.getColumn('B').width = 51;
  sheet.getColumn('C').width = 18;
  const line = {style: 'thin', color: {argb: 'FF9EB4C1'}};
  const ochre = {type: 'pattern', pattern: 'solid', fgColor: {argb: 'FFEAF1F5'}};
  for (const [where, text, options] of [
    ['B2', 'Синтетическая сверка, не 85‑К', {size: 14, bold: true}],
    ['B3', SHEET, {size: 10}],
    ['B5', 'Версия шаблона: 1', {size: 10}],
    ['B6', 'Число зачисленных на выбранную дату, чел.', {size: 10}]
  ]) {
    const cell = sheet.getCell(where);
    cell.value = text;
    cell.font = {name: 'Arial', color: {argb: 'FF233B50'}, ...options};
    cell.alignment = {vertical: 'middle', horizontal: 'left'};
  }
  for (const where of ['B2', 'C2']) sheet.getCell(where).border = {bottom: line};
  const value = sheet.getCell(VALUE_CELL);
  value.numFmt = '#,##0';
  value.font = {name: 'Arial', size: 10, bold: true, color: {argb: 'FF233B50'}};
  value.alignment = {vertical: 'middle', horizontal: 'right'};
  value.fill = ochre;
  sheet.getRow(2).height = 23;
  for (const row of [3, 5, 6]) sheet.getRow(row).height = 14;
}

async function work() {
  requireExact(process.argv.length === 2 && process.version === 'v24.22.3');
  const {value, bundle, template} = input();
  const Excel = exceljs(bundle);
  const workbook = new Excel.Workbook();
  if (value === CREATE_FIXED_FIXTURE) {
    blank(workbook);
  } else {
    await workbook.xlsx.load(new Uint8Array(template));
    const sheet = workbook.getWorksheet(SHEET);
    requireExact(workbook.worksheets.length === 1 && sheet?.state === 'visible'
      && sheet.getCell(VALUE_CELL).value === null);
    sheet.getCell(VALUE_CELL).value = value;
  }
  const output = Buffer.from(await workbook.xlsx.writeBuffer());
  requireExact(output.length > 0 && output.length <= XLSX_MAX);
  process.stdout.write(output);
}

work().catch(() => { process.exitCode = 1; });
