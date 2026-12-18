"""Offline fail-closed preparation, privacy, and atomic no-replace contracts."""
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.dont_write_bytecode = True
import prepare_edu_form_kinds as prep


HEADER = 'Код;Название\n'
CELLS = [('00000050071203', 'Синтетический; "первый"'), ('9007199254775501', 'Синтетический второй')]
CSV = ('\ufeffКод;Название\r\n00000050071203;"Синтетический; ""первый"""\r\n'
       '9007199254775501;Синтетический второй\r\n').encode('utf-8')
OLD = {'format': prep.FORMAT, 'collection': prep.COLLECTION, 'dataSource': 'main',
       'capturedAtUtc': '2028-02-29T12:30:00Z', 'complete': True, 'totalCount': 1,
       'rows': [{'code': 'old-code', 'title': 'Контроль'}]}


def wire(value):
    return json.dumps(value, ensure_ascii=True).encode('ascii')


def zip_shape(extra=None, large=0):
    result = BytesIO()
    with zipfile.ZipFile(result, 'w', zipfile.ZIP_DEFLATED) as package:
        for name in sorted(prep.PARTS):
            package.writestr(name, b'x' + b'Z' * (large if name.endswith('sheet1.xml') else 0))
        if extra:
            package.writestr(extra, b'synthetic')
    return result.getvalue()


class PrepareTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.private = Path(directory.name)
        self.source = self.private / 'private-first-name.csv'
        self.inventory = self.private / 'private-inventory.json'
        self.destination = self.private / 'prepared.xlsx'
        self.app = self.private / 'trusted-synthetic-app'
        self.app.mkdir()
        self.source.write_bytes(CSV)
        self.inventory.write_bytes(wire(OLD))
        self.args = ['--csv', str(self.source), '--inventory', str(self.inventory), '--output',
                     str(self.destination), '--app', str(self.app), '--reviewed-complete-catalog']

    def invoke(self, args=None):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            try:
                status = prep.main(self.args if args is None else args)
            except SystemExit as exc:
                status = exc.code
        return status, out.getvalue(), err.getvalue()

    def assert_redacted(self, output):
        for value in (str(self.private), self.source.name, self.inventory.name, self.destination.name,
                      '9007199254775501', 'Синтетический', 'old-code', 'Контроль'):
            self.assertNotIn(value, output)

    def test_csv_literals_and_exact_codes_are_not_normalized(self):
        self.assertEqual(prep.csv_rows(CSV), CELLS)
        rows = [('code', 'Название'), ('CODE', 'Название'), ('0001', 'Название'), ('1', 'Название'),
                ('e\u0301', 'Название'), ('é', 'Название')]
        encoded = (HEADER + '\n'.join(';'.join(pair) for pair in rows)).encode()
        self.assertEqual(prep.csv_rows(encoded), rows)
        self.assertEqual(prep.inventory_codes(wire({**OLD, 'totalCount': 0, 'rows': []})), set())

    def test_malformed_csv_refuses_before_writer_and_leaves_no_artifact(self):
        cases = (
            (b'\xff\x00', 'invalid_utf8_csv'),
            ('Название;Код\nA;B\n', 'unexpected_csv_header'),
            ('"Код";"Название"\nA;B\n', 'unexpected_csv_header'),
            (HEADER, 'csv_row_limit'),
            (HEADER + ''.join(f'{n};B\n' for n in range(101)), 'csv_row_limit'),
            (HEADER + 'a;b;c\n', 'invalid_csv_record'),
            (HEADER + 'a;bad"quote\n', 'invalid_csv_record'),
            (HEADER + '"a\nb";c\n', 'invalid_csv_record'),
            (HEADER + 'a;b\n\n', 'invalid_csv_record'),
            (HEADER + 'a;b\r', 'invalid_csv_record'),
            (HEADER + 'a;b\na;c\n', 'duplicate_csv_code'),
            (HEADER + 'old-code;Свежая строка\n', 'code_already_in_inventory'),
            (HEADER + 'a;\u00a0B\n', 'nonliteral_cell'),
            (HEADER + 'a;B\ufeff\n', 'nonliteral_cell'),
            (HEADER + 'a;B\tC\n', 'nonliteral_cell'),
            (HEADER + 'a;B\x00C\n', 'nonliteral_cell'),
            (HEADER + 'a;B\u202eC\n', 'nonliteral_cell'),
            (HEADER + 'a;B\u2028C\n', 'nonliteral_cell'),
            (HEADER + 'a;B\ufffeC\n', 'nonliteral_cell'),
            (HEADER + 'a;' + 'x' * 256 + '\n', 'nonliteral_cell'),
            (HEADER + '=HYPERLINK(test);B\n', 'formula_like_cell'),
            (HEADER + 'a;＝test\n', 'formula_like_cell'),
            (HEADER + 'a;@test\n', 'formula_like_cell'),
            (HEADER + 'a;+test\n', 'formula_like_cell'),
            (HEADER + '-test;B\n', 'formula_like_cell'),
            (HEADER + '_x0041_;B\n', 'reserved_excel_escape'),
            (HEADER + 'a;pre_X0042_post\n', 'reserved_excel_escape'),
        )
        with patch.object(prep, 'workbook') as writer:
            names = set(self.private.iterdir())
            for raw, code in cases:
                with self.subTest(code=code):
                    self.source.write_bytes(raw.encode('utf-8') if isinstance(raw, str) else raw)
                    self.assertEqual(self.invoke(), (1, '', prep.REFUSAL + code + '\n'))
                    self.assertEqual(set(self.private.iterdir()), names)
            writer.assert_not_called()

    def test_partial_or_malformed_inventory_refuses_before_writer(self):
        cases = [(wire(OLD | change), code) for change, code in (
            ({'complete': False}, 'incomplete_catalog_inventory'),
            ({'complete': 1}, 'incomplete_catalog_inventory'),
            ({'totalCount': True}, 'incomplete_catalog_inventory'),
            ({'totalCount': 2}, 'incomplete_catalog_inventory'),
            ({'collection': 'another-catalog'}, 'invalid_catalog_inventory'),
            ({'dataSource': 'unreviewed'}, 'invalid_catalog_inventory'),
            ({'capturedAtUtc': '2028-02-30T12:30:00Z'}, 'invalid_catalog_inventory'),
            ({'page': 1}, 'invalid_catalog_inventory'),
            ({'rows': [{'code': 'a', 'title': 'b', 'id': 1}]}, 'invalid_catalog_inventory'),
            ({'rows': [{'code': 'a', 'title': '\ud800'}]}, 'nonliteral_cell'),
            ({'rows': [{'code': 'old-code', 'title': ' =secret'}]}, 'nonliteral_cell'),
            ({'rows': [{'code': 'old-code', 'title': '-secret'}]}, 'formula_like_cell'),
            ({'rows': [{'code': 'old-code_X000D_', 'title': 'Синтетический'}]}, 'reserved_excel_escape'),
            ({'rows': OLD['rows'] * 2, 'totalCount': 2}, 'duplicate_inventory_code'),
        )]
        cases.append((b'{"dataSource":"other",' + wire(OLD)[1:], 'invalid_catalog_inventory'))
        with patch.object(prep, 'workbook') as writer:
            for data, code in cases:
                with self.subTest(code=code):
                    self.inventory.write_bytes(data)
                    status, out, err = self.invoke()
                    self.assertEqual((status, out, err), (1, '', prep.REFUSAL + code + '\n'))
                    self.assert_redacted(err)
                    self.assertFalse(self.destination.exists())
            writer.assert_not_called()

    def test_missing_attestation_and_unknown_argument_do_not_open_inputs(self):
        with patch.object(prep, 'bounded_read') as reader:
            for args in (self.args[:-1], [*self.args, '--secret-spare-argument', str(self.private)]):
                rc, out, err = self.invoke(args)
                self.assertEqual((rc, out), (2, ''))
                self.assertTrue(err.endswith(prep.REFUSAL + 'invalid_arguments\n'))
                self.assertNotIn('--secret-spare-argument', err)
                self.assert_redacted(err)
            reader.assert_not_called()

    def test_bounded_owned_regular_inputs_without_symlink_hardlink_or_fifo(self):
        def refused(reason):
            self.assertEqual(self.invoke(), (1, '', prep.REFUSAL + reason + '\n'))
            self.assertFalse(self.destination.exists())
        with patch.object(prep, 'workbook') as writer:
            self.source.write_bytes(b'x' * (prep.MAX_CSV + 1))
            refused('csv_size_limit')
            self.source.unlink()
            self.source.symlink_to(self.inventory)
            refused('csv_read_failed')
            self.source.unlink()
            os.link(self.inventory, self.source)
            refused('csv_not_owned_regular_file')
            self.source.unlink()
            os.mkfifo(self.source)
            refused('csv_not_owned_regular_file')
            writer.assert_not_called()

    def test_success_has_private_exact_bytes_count_and_hash_only(self):
        blob = zip_shape()
        with patch.object(prep, 'workbook', return_value=blob) as writer:
            rc, out, err = self.invoke()
        writer.assert_called_once_with(CELLS, self.app)
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'preparedRows': 2, 'reviewedInventoryRows': 1,
                                          'xlsxSha256': hashlib.sha256(blob).hexdigest()})
        self.assert_redacted(out)
        self.assertEqual(self.destination.read_bytes(), blob)
        self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o600)
        self.assertEqual(self.destination.stat().st_nlink, 1)
        self.assertFalse(list(self.private.glob('.education-form-kinds-*')))

    def test_existing_output_and_dangling_symlink_are_never_replaced(self):
        with patch.object(prep, 'workbook') as writer:
            self.destination.write_bytes(b'preserve')
            self.assertEqual(self.invoke(), (1, '', prep.REFUSAL + 'output_exists\n'))
            self.assertEqual(self.destination.read_bytes(), b'preserve')
            self.destination.unlink()
            self.destination.symlink_to('missing-controlled-target')
            self.assertEqual(self.invoke(), (1, '', prep.REFUSAL + 'output_exists\n'))
            self.assertEqual(os.readlink(self.destination), 'missing-controlled-target')
            writer.assert_not_called()

    def test_race_does_not_replace_contender_and_cleans_stage(self):
        link = os.link

        def race(src, target, **kw):
            self.destination.symlink_to('controlled-race')
            return link(src, target, **kw)

        with patch.object(prep.os, 'link', side_effect=race), patch.object(prep, 'workbook', return_value=zip_shape()):
            self.assertEqual(self.invoke(), (1, '', prep.REFUSAL + 'output_exists\n'))
        self.assertEqual(os.readlink(self.destination), 'controlled-race')
        self.assertFalse(list(self.private.glob('.education-form-kinds-*')))

    def test_failed_write_no_target_and_post_link_sync_is_explicit(self):
        blob = zip_shape()
        with patch.object(prep, 'workbook', return_value=blob), patch.object(
                prep.os, 'fsync', side_effect=OSError('private fs detail')):
            self.assertEqual(self.invoke(), (1, '', prep.REFUSAL + 'output_write_failed\n'))
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.private.glob('.education-form-kinds-*')))
        with patch.object(prep, 'workbook', return_value=blob), patch.object(
                prep.os, 'fsync', side_effect=[None, OSError('private fs detail')]):
            self.assertEqual(self.invoke(), (1, '', prep.REFUSAL + 'output_published_sync_uncertain\n'))
        self.assertEqual(self.destination.read_bytes(), blob)

    def test_pinned_worker_is_bounded_scrubbed_and_zip_closed(self):
        for raw in (b'not workbook', zip_shape('xl/externalLinks/externalLink1.xml'), zip_shape(large=2 * prep.MAX_XLSX)):
            with self.subTest(size=len(raw)), self.assertRaisesRegex(prep.Refused, 'unexpected_xlsx_package'):
                prep.check_zip(raw)
        with patch.object(prep.shutil, 'which', return_value='/usr/bin/node'), patch.object(
                prep.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, zip_shape())) as engine:
            self.assertEqual(self.invoke()[0], 0)
        [argv], kwargs = engine.call_args
        self.assertEqual(argv, ['/usr/bin/node', str(prep.WRITER.resolve()), str(self.app.resolve())])
        self.assertEqual(json.loads(kwargs['input']), [list(prep.HEADERS), *map(list, CELLS)])
        self.assertEqual(kwargs['timeout'], 20)
        self.assertEqual(set(kwargs['env']), {'PATH', 'LANG', 'TZ'})

    def test_output_directory_must_be_owned_private_and_not_an_alias(self):
        outer = self.private / 'unprotected'
        outer.mkdir()
        outer.chmod(0o755)
        alias = self.private / 'aliased'
        alias.symlink_to(self.private, target_is_directory=True)
        with patch.object(prep, 'workbook') as writer:
            for directory in (outer, alias):
                args = self.args.copy()
                args[args.index('--output') + 1] = str(directory / 'new.xlsx')
                self.assertEqual(self.invoke(args), (1, '', prep.REFUSAL + 'private_output_directory_required\n'))
            writer.assert_not_called()


if __name__ == '__main__':
    unittest.main()
