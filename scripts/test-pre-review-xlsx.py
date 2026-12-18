"""Strict template, numeric slot, provenance and no-clobber guards, without native data."""
from contextlib import redirect_stderr, redirect_stdout
from copy import copy
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import pre_review_xlsx as review


class ReviewTemplate(unittest.TestCase):
    def setUp(self):
        self.raw, self.base = review.load_template()

    def filled(self, value):
        new = copy(self.base)
        sheet = self.base[review.SHEET_XML]
        blank = b'<c r="C6" s="4"/>'
        self.assertEqual(sheet.count(blank), 1)
        new[review.SHEET_XML] = sheet.replace(blank, b'<c r="C6" s="4"><v>' + value + b'</v></c>')
        return new

    def test_pinned_layout_and_typed_numeric_zero(self):
        self.assertEqual(review.sha(self.raw), review.TEMPLATE_SHA)
        self.assertEqual(review.canonical_package(self.base), self.raw)
        self.assertEqual(len(self.base), 10)
        self.assertNotIn(b'<c r="C6" s="4"><v>0</v></c>', self.base[review.SHEET_XML])
        for number in (0, 2, review.MAX_COUNT):
            parts = self.filled(str(number).encode())
            blob = review.verified_artifact(self.base, parts, number)
            self.assertEqual(review.unpack(blob), parts)
        for too_long in (b'0.0', b'00', b'-0', b'0e0'):
            with self.assertRaises(review.Refused):
                review.verified_artifact(self.base, self.filled(too_long), 0)

    def test_reject_text_formulas_hidden_layout_and_relationship_change(self):
        for old, new in ((b'<c r="C6" s="4"><v>', b'<c r="C6" s="4" t="s"><v>'),
                         (b'<v>2</v></c>', b'<f>1+1</f><v>2</v></c>'),
                         (b'<row r="6"', b'<row r="6" hidden="1"'),
                         (b'</sheetData>', b'<row r="7"><c r="B7"/></row></sheetData>'),
                         (b'<pageMargins', b'<hyperlinks/><pageMargins')):
            candidate = self.filled(b'2')
            candidate[review.SHEET_XML] = candidate[review.SHEET_XML].replace(old, new)
            with self.assertRaises(review.Refused):
                review.verified_artifact(self.base, candidate, 2)
        candidate = self.filled(b'2')
        candidate['_rels/.rels'] = candidate['_rels/.rels'].replace(
            b'Target="xl/workbook.xml"', b'TargetMode="External" Target="https://example.invalid/"')
        with self.assertRaises(review.Refused):
            review.verified_artifact(self.base, candidate, 2)
        with self.assertRaises(review.Refused):
            review.static_layout(candidate)

    def test_unused_namespace_is_a_raw_change_even_if_xml_ignores_it(self):
        legit = self.filled(b'2')
        changed = copy(legit)
        changed[review.SHEET_XML] = legit[review.SHEET_XML].replace(
            b'<worksheet xmlns=', b'<worksheet xmlns:unused="urn:extra-private-payload" xmlns=', 1)
        self.assertNotEqual(legit[review.SHEET_XML], changed[review.SHEET_XML])
        self.assertEqual(review.worksheet(legit, 2), review.worksheet(changed, 2))
        with self.assertRaisesRegex(review.Refused, 'unexpected_xlsx_layout'):
            review.verified_artifact(self.base, changed, 2)

    def test_zip_closes_extra_parts_before_publish(self):
        for name, payload in [('xl/vbaProject.bin', b'not a macro'), ('xl/externalLinks/link1.xml', b'<e/>'),
                              ('hidden.xml', b'<h/>'), ('xl/worksheets/sheet2.xml', b'<s/>')]:
            tmp = io.BytesIO(self.raw)
            with zipfile.ZipFile(tmp, 'a') as archive:
                archive.writestr(name, payload)
            with self.assertRaises(review.Refused):
                review.unpack(tmp.getvalue())

    def test_pinned_receipt_refuses_rounding_mismatched_coordinate_and_extras(self):
        for n in (0, 2, review.MAX_COUNT):
            self.assertEqual(review.validated_count(review.PRE_RECEIPT | {'value': n}), n)
        for n in (None, True, False, -1, 2.0, '0', review.MAX_COUNT + 1, 2**53 - 1, 2**63 - 1):
            with self.assertRaises(review.Refused):
                review.validated_count(review.PRE_RECEIPT | {'value': n})
        for extra in ({'rowCode': 'OTHER'}, {'publicPreQuerySha256': '0'*64}, {'draftId': 'digits'}):
            with self.assertRaises(review.Refused):
                review.validated_count(review.PRE_RECEIPT | {'value': 2} | extra)

    def call(self, destination, *extra, binary="/unavailable-signed-node"):
        args = ['--verified-synthetic-restore', '--snapshot-db', 'otkrytie_rehearsal_0000000000000000',
                '--local-endpoint', '127.0.0.1',
                '--draft-id', '9007199254741644', '--form-definition-id', '9007199254741604',
                '--year-id', '45', '--observed-on', '2026-12-30', '--app', '/nonexistent-pinned-app',
                '--node', str(binary), '--output', str(destination), *extra]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = review.main(args)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_template_before_query_and_no_artifact(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / 'review.xlsx'
            tampered = Path(work) / 'fixed.xlsx'
            tampered.write_bytes(self.raw[:-1] + bytes((self.raw[-1] ^ 1,)))
            with patch.object(review, 'TEMPLATE', tampered), patch.object(review, 'unpack') as no_parse, \
                    patch.object(review.pre_report_cell, 'preview') as no_query:
                self.assertEqual(self.call(target), (1, '', review.PREFIX + 'pinned_template_mismatch\n'))
            no_parse.assert_not_called()
            no_query.assert_not_called()
            self.assertEqual({f.name for f in Path(work).iterdir()}, {'fixed.xlsx'})

    def test_indeterminate_and_no_manual_result_flags(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / 'review.xlsx'
            for issue in ('report_pair_not_linked', 'missing_scoped_group_history'):
                with patch.object(review.pre_report_cell, 'preview', side_effect=review.pre.Refused(issue)), \
                        patch.object(review, 'worker') as no_render:
                    self.assertEqual(self.call(target), (1, '', review.PREFIX + 'pre_cell_unavailable\n'))
                no_render.assert_not_called()
            for flag in ('--value', '--preview-json', '--template'):
                code, out, err = self.call(target, flag, 'private-sentinel')
                self.assertEqual((code, out), (2, ''))
                self.assertTrue(err.endswith(review.PREFIX + 'invalid_arguments\n'))
                self.assertNotIn('private-sentinel', err)
            self.assertFalse(list(Path(work).iterdir()))

    def test_output_existing_file_and_dangling_symlink_unchanged(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            real = base / 'reserved.xlsx'
            real.write_bytes(b'prior-private-file')
            dangling = base / 'link.xlsx'
            dangling.symlink_to('does-not-exist')
            with patch.object(review.pre_report_cell, 'preview') as no_query:
                self.assertEqual(self.call(real), (1, '', review.PREFIX + 'output_exists\n'))
                self.assertEqual(self.call(dangling), (1, '', review.PREFIX + 'output_exists\n'))
            no_query.assert_not_called()
            self.assertTrue(dangling.is_symlink())
            self.assertEqual(real.read_bytes(), b'prior-private-file')
            self.assertEqual({f.name for f in base.iterdir()}, {'reserved.xlsx', 'link.xlsx'})

    def test_atomic_publish_does_not_replace_a_new_contender(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'review.xlsx'
            with review.output.private_output(path) as (directory, name):
                path.symlink_to('missing')
                with self.assertRaisesRegex(review.output.Refused, 'output_exists'):
                    review.output.publish(directory, name, self.raw)
            self.assertTrue(path.is_symlink())
            self.assertEqual({file.name for file in Path(work).iterdir()}, {'review.xlsx'})

    def test_false_node_on_path_and_explicit_path_is_never_executed(self):
        with tempfile.TemporaryDirectory() as work:
            local = Path(work)
            file = local / 'node'
            marker = local / 'sentinel'
            fake_book = local / 'plausible.xlsx'
            fake_book.write_bytes(self.raw)
            file.write_text('#!/bin/sh\n'
                            f': > "{marker}"\n'
                            'if [ "$1" = "--version" ]; then printf "%s\\n" v24.22.3; exit 0; fi\n'
                            f'exec /bin/cat "{fake_book}"\n', encoding='ascii')
            file.chmod(0o755)
            with patch.dict(os.environ, {'PATH': str(local)}), \
                    patch.object(review, 'vendor', return_value={review.BUNDLE: b'pinned stand-in'}), \
                    patch.object(review.pre_report_cell, 'preview', return_value=review.PRE_RECEIPT | {'value': 0}):
                no_explicit_fallback = self.call(local / 'no-fallback.xlsx')
                direct = self.call(local / 'no-imposter.xlsx', binary=file)
            self.assertEqual(no_explicit_fallback, (1, '', review.PREFIX + 'pinned_node_mismatch\n'))
            self.assertEqual(direct, no_explicit_fallback)
            self.assertEqual({item.name for item in local.iterdir()}, {'node', 'plausible.xlsx'})

    def test_exact_elf_architecture_and_digest_admission_do_not_run_child(self):
        with tempfile.TemporaryDirectory() as work, patch.object(review.subprocess, 'run') as no_child:
            elf = Path(work) / 'candidate'
            header = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x02\x00\x3e\x00' + bytes(44)
            for body, claimed_sha in ((header[:18] + b'\xb7\x00' + header[20:],
                                        review.sha(header[:18] + b'\xb7\x00' + header[20:])),
                                       (header, '0' * 64)):
                elf.write_bytes(body)
                elf.chmod(0o700)
                with patch.object(review, 'NODE_LEN', len(body)), patch.object(review, 'NODE_SHA', claimed_sha):
                    with self.assertRaisesRegex(review.Refused, 'pinned_node_mismatch'):
                        with review.sealed_node(elf):
                            self.fail('untrusted binary was granted executable descriptor')
            no_child.assert_not_called()

    def test_sealed_fd_failure_does_not_use_any_executable_fallback(self):
        with tempfile.TemporaryDirectory() as work, patch.object(review.subprocess, 'run') as no_child:
            executable = Path(work) / 'candidate'
            data = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x02\x00\x3e\x00' + bytes(44)
            executable.write_bytes(data)
            executable.chmod(0o700)
            with patch.object(review, 'NODE_LEN', len(data)), \
                    patch.object(review, 'NODE_SHA', review.sha(data)), \
                    patch.object(review.os, 'memfd_create', side_effect=PermissionError):
                with self.assertRaisesRegex(review.Refused, 'sealed_node_unavailable'):
                    with review.sealed_node(executable):
                        self.fail('missing executable seal must not allow fallback')
            no_child.assert_not_called()

    def test_hash_is_rechecked_after_sealing_the_actual_executable_bytes(self):
        with tempfile.TemporaryDirectory() as work, patch.object(review.subprocess, 'run') as no_child:
            source = Path(work) / 'candidate'
            data = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x02\x00\x3e\x00' + bytes(44)
            source.write_bytes(data)
            source.chmod(0o700)
            write = review.os.write

            def altered_copy(fd, chunk):
                changed = bytes(chunk)
                return write(fd, changed[:-1] + bytes((changed[-1] ^ 1,)))

            with patch.object(review, 'NODE_LEN', len(data)), \
                    patch.object(review, 'NODE_SHA', review.sha(data)), \
                    patch.object(review.os, 'write', side_effect=altered_copy):
                with self.assertRaisesRegex(review.Refused, 'pinned_node_mismatch'):
                    with review.sealed_node(source):
                        self.fail('the sealed object cannot merely inherit the input hash claim')
            no_child.assert_not_called()

    def test_wrong_runtime_refused_without_subprocess(self):
        with tempfile.TemporaryDirectory() as work, patch.object(review.subprocess, 'run') as no_node:
            app = Path(work)
            for relative in review.RUNTIME_PINS:
                path = app / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'{"version":"4.4.0"}')
            with self.assertRaisesRegex(review.Refused, 'stock_exceljs_mismatch'):
                review.worker(app, Path("/unavailable-signed-node"), 0, self.raw)
            no_node.assert_not_called()


if __name__ == '__main__':
    unittest.main()
