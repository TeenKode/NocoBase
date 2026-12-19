"""Offline false-pass guards. Real import and CRUD run separately in native CI."""
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from email.message import Message
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

sys.dont_write_bytecode = True
import form_kind_reconcile_ci as fixture
import reconcile_edu_form_kind_import as logic
import edu_form_kind_import_xlsx as xlsx


HERE = Path(__file__).resolve().parent
GOLDEN = HERE / 'fixtures/edu-form-kind-55-literal.xlsx'
GOLDEN_SHA = '0479d06d2120d73a3ec843453ab86c5dbb8ee251bc64e782fd245bdb45eb7773'
# Genuine stock .55 specimen, not fabricated by the product's writer profile.
NEW = (('0000234162', 'Синтетические <>&; "кавычки", NB\u00a0SP'),
       ('90071992547849242137', "Запятая, & 'ага' и 🟠"))
OLD = {'ci-old-1': 'Контроль', 'ci-old-2': 'Второй контроль'}
NOW = datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
BASELINE_TIME = NOW - timedelta(seconds=30)
AFTER = NOW + timedelta(seconds=30)


def capture(entries, stamp, **override):
    data = {'format': logic.preparation.FORMAT, 'collection': logic.COLLECTION, 'dataSource': logic.DATA_SOURCE,
            'capturedAtUtc': stamp.strftime('%Y-%m-%dT%H:%M:%SZ'), 'complete': True, 'totalCount': len(entries),
            'rows': [{'code': code, 'title': title} for code, title in entries.items()]}
    return logic.canonical(data | override)


def receipt(blob, *, prepared=2, baseline=len(OLD)):
    return (json.dumps({'preparedRows': prepared, 'reviewedInventoryRows': baseline,
                        'xlsxSha256': hashlib.sha256(blob).hexdigest()}, sort_keys=True) + '\n').encode('ascii')


def csv_bytes(rows):
    writer = io.StringIO(newline='')
    csv.writer(writer, delimiter=';').writerows([logic.preparation.HEADERS, *rows])
    return writer.getvalue().encode('utf-8')


def zip_profile(parts, *, clock=400, hidden_stream=None):
    """Unit mutations with internally coherent raw ZIP fields; no app calls."""
    local, central = bytearray(), bytearray()
    for name, payload in parts.items():
        packed = zlib.compress(payload, wbits=-15)
        if name == hidden_stream:
            packed += zlib.compress(b'extra compressed stream', wbits=-15)
        name = name.encode('ascii')
        crc = zlib.crc32(payload)
        day = 23955
        central.extend(xlsx.CENTRAL.pack(b'PK\x01\x02', 813, 20, 8, 8, clock, day, crc, len(packed), len(payload),
                                         len(name), 0, 0, 0, 0, 2175008800, len(local)))
        central.extend(name)
        local.extend(xlsx.LOCAL.pack(b'PK\x03\x04', 20, 8, 8, clock, day, 0, 0, 0, len(name), 0))
        local.extend(name + packed)
        local.extend(xlsx.DESCRIPTOR.pack(b'PK\x07\x08', crc, len(packed), len(payload)))
    eocd = xlsx.END.pack(b'PK\x05\x06', 0, 0, len(parts), len(parts), len(central), len(local), 0)
    return bytes(local + central + eocd)


class Guards(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.book = GOLDEN.read_bytes()
        self.assertEqual(hashlib.sha256(self.book).hexdigest(), GOLDEN_SHA)
        self.bound = {'baseline': self.put('baseline.json', capture(OLD, BASELINE_TIME)),
                      'csv': self.put('original.csv', csv_bytes(NEW)), 'xlsx': self.put('forms.xlsx', self.book),
                      'receipt': self.put('receipt.json', receipt(self.book))}
        self.case = self.parent / 'case.json'
        self.after = self.put('after.json', capture(dict(reversed(list((OLD | dict(NEW)).items()))), AFTER))

    def put(self, name, value):
        path = self.parent / name
        path.write_bytes(value)
        path.chmod(0o600)
        return path

    def argv(self, mode, *, paths=None, case=None, after=None, attest=True):
        values = self.bound | (paths or {})
        args = [mode, '--case', str(case or self.case)]
        for key in logic.LIMITS:
            args += ['--' + key, str(values[key])]
        if mode == 'reconcile':
            args += ['--after', str(after or self.after)]
        if attest:
            args += ['--verified-idle-synthetic-baseline' if mode == 'freeze'
                     else '--verified-fresh-same-idle-synthetic-source']
        return args

    def invoke(self, command, *, at=None, **opts):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(logic, 'now_utc', return_value=at or (NOW if command == 'freeze' else AFTER)), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                code = logic.main(self.argv(command, **opts))
            except SystemExit as end:
                code = end.code
        return code, stdout.getvalue(), stderr.getvalue()

    def stop(self, command, why, **kwargs):
        code, out, err = self.invoke(command, **kwargs)
        self.assertEqual((code, out, err), (1, '', logic.PREFIX + why + '\n'))
        self.assertNotIn(str(self.parent), err)
        self.assertNotIn(NEW[0][0], err)

    def freeze(self):
        self.assertEqual(self.invoke('freeze'), (0, '{"status": "mayHaveBeenSent"}\n', ''))
        return self.case.read_bytes()

    def test_actual_pinned_old_writer_uses_closed_zip_and_literal_sheet(self):
        xlsx.validate(self.book, NEW)
        parts = xlsx.unpack(self.book)
        self.assertEqual(tuple(parts), xlsx.MEMBERS)
        self.assertEqual(parts[xlsx.SHEET], xlsx.expected_sheet(NEW))
        self.assertIn(NEW[0][0].encode('ascii'), parts[xlsx.SHEET])
        self.assertIn(NEW[1][0].encode('ascii'), parts[xlsx.SHEET])
        self.assertEqual(xlsx.unpack(zip_profile(parts)), parts)
        with self.assertRaisesRegex(xlsx.Invalid, xlsx.LITERALS):
            xlsx.validate(self.book, tuple(reversed(NEW)))

    def test_xml_literal_type_formula_external_or_surplus_payload_refused(self):
        parts = xlsx.unpack(self.book)
        for mutation in (
                parts | {xlsx.SHEET: parts[xlsx.SHEET].replace(b'r="A2" t="str"', b'r="A2" t="n"', 1)},
                parts | {xlsx.SHEET: parts[xlsx.SHEET].replace(b'<v>0000234162</v>',
                                                              b'<f>1+1</f><v>0000234162</v>', 1)},
                parts | {xlsx.SHEET: parts[xlsx.SHEET].replace(b'<worksheet ', b'<worksheet xmlns:e="urn:extra" ', 1)},
                parts | {'_rels/.rels': parts['_rels/.rels'].replace(b'xl/workbook.xml', b'https://example.test/old')},
                parts | {'docProps/app.xml': parts['docProps/app.xml'] + b'<extra/>'},
                parts | {'extra.xml': b'<hidden/>'},
        ):
            with self.assertRaises(xlsx.Invalid):
                xlsx.validate(zip_profile(mutation), NEW)

    def test_zip_multiple_views_crc_trailer_and_extra_stream_refused(self):
        parts = xlsx.unpack(self.book)
        mutated = bytearray(self.book)
        mutated[xlsx.LOCAL.size] = ord('h')  # Local name differs from its exact central member.
        checksum = self.book.index(b'PK\x07\x08')
        corrupt = bytearray(self.book)
        corrupt[checksum + 4] ^= 16
        for blob in (b'prefix' + self.book, self.book + b'trailer', bytes(mutated), bytes(corrupt),
                     zip_profile(parts, hidden_stream=xlsx.SHEET), zip_profile(parts, clock=65535)):
            with self.assertRaisesRegex(xlsx.Invalid, xlsx.PROFILE):
                xlsx.validate(blob, NEW)

    def test_freeze_is_private_closed_no_clobber_and_not_sent(self):
        raw = self.freeze()
        saved = json.loads(raw)
        self.assertEqual(saved.keys(), {'format', 'collection', 'dataSource', 'mayHaveBeenSent',
                                       'recordedAtUtc', 'inputSha256', 'baselineRows',
                                       'intendedRows', 'expectedCatalogSha256'})
        self.assertIs(saved['mayHaveBeenSent'], True)
        self.assertEqual(saved['inputSha256'],
                         {key: logic.sha(path.read_bytes()) for key, path in self.bound.items()})
        self.assertEqual(saved['expectedCatalogSha256'], logic.sha(logic.canonical(OLD | dict(NEW))))
        self.assertEqual(self.case.lstat().st_mode & 0o777, 0o600)
        self.assertEqual(self.case.lstat().st_nlink, 1)
        self.assertNotIn(NEW[0][0].encode('ascii'), raw)
        self.stop('freeze', 'case_exists')
        self.assertEqual(self.case.read_bytes(), raw)
        blocked = self.parent / 'dangling.json'
        blocked.symlink_to('no-target')
        self.stop('freeze', 'case_exists', case=blocked)
        self.assertEqual(os.readlink(blocked), 'no-target')

    def test_competing_destination_between_open_and_publish_is_never_replaced(self):
        actual = logic.inputs
        def during(args):
            self.case.write_bytes(b'new local owner file')
            return actual(args)
        with patch.object(logic, 'inputs', side_effect=during):
            self.stop('freeze', 'output_exists')
        self.assertEqual(self.case.read_bytes(), b'new local owner file')
        self.assertFalse(any(path.name.startswith('.education-form-kinds-') for path in self.parent.iterdir()))

    def test_later_same_content_reorder_is_not_authorship_and_keeps_inputs(self):
        raw = self.freeze()
        before = {file: file.read_bytes() for file in self.parent.iterdir()}
        self.assertEqual(self.invoke('reconcile'), (0, '{"status": "current_match_do_not_resend"}\n', ''))
        self.assertEqual(self.case.read_bytes(), raw)
        self.assertEqual({file: file.read_bytes() for file in self.parent.iterdir()}, before)

    def test_absent_partial_extra_wrong_unchanged_count_and_baseline_replacement_stop(self):
        self.freeze()
        expected = OLD | dict(NEW)
        alternatives = (
            OLD, OLD | dict(NEW[:1]),
            expected | {NEW[0][0]: 'wrong title with the same key and count'},
            expected | {'new unrelated code': 'outside selection'},
            {code: title for code, title in expected.items() if code != 'ci-old-1'} | {'lookalike': OLD['ci-old-1']},
            expected | {'ci-old-2': 'prior row overwritten'},
        )
        for i, value in enumerate(alternatives):
            with self.subTest(i=i):
                path = self.put('observed-' + str(i) + '.json', capture(value, AFTER))
                self.stop('reconcile', 'current_catalog_does_not_match', after=path)

    def test_older_future_and_old_receipt_clock_are_not_freshness(self):
        self.freeze()
        for stamp, why in ((NOW, 'after_not_later_than_case'),
                           (NOW - timedelta(seconds=1), 'after_not_later_than_case'),
                           (NOW + timedelta(days=1), 'after_not_recent')):
            path = self.put('bad-after.json', capture(OLD | dict(NEW), stamp))
            self.stop('reconcile', why, after=path)
        self.stop('reconcile', 'after_not_recent', at=AFTER + timedelta(minutes=16))
        # The case may be old, but independently fresh current evidence is
        # still useful. The baseline was recent when the old case was frozen.
        later = AFTER + timedelta(days=3)
        path = self.put('fresh-on-new-day.json', capture(OLD | dict(NEW), later))
        self.assertEqual(self.invoke('reconcile', after=path, at=later),
                         (0, '{"status": "current_match_do_not_resend"}\n', ''))

    def test_old_baseline_or_missing_attestation_cannot_freeze(self):
        self.stop('freeze', 'baseline_not_recent', at=BASELINE_TIME + timedelta(minutes=16))
        self.stop('freeze', 'baseline_not_recent', at=BASELINE_TIME - timedelta(seconds=1))
        code, out, err = self.invoke('freeze', attest=False)
        self.assertEqual((code, out), (2, ''))
        self.assertTrue(err.endswith('invalid_or_unverified_arguments\n'))
        self.assertFalse(self.case.exists())
        self.freeze()
        self.assertEqual(self.invoke('reconcile', attest=False)[:2], (2, ''))

    def test_every_bound_raw_input_reencoding_refuses_even_same_content(self):
        raw = self.freeze()
        spare = zip_profile(xlsx.unpack(self.book))
        self.assertNotEqual(self.book, spare)
        xlsx.validate(spare, NEW)
        substitutions = {
            'baseline': json.dumps(json.loads(self.bound['baseline'].read_bytes()), ensure_ascii=False, indent=2).encode(),
            'csv': b'\xef\xbb\xbf' + self.bound['csv'].read_bytes(),
            'xlsx': spare,
            'receipt': self.bound['receipt'].read_bytes().replace(b' ', b'  ', 1),
        }
        for key, altered in substitutions.items():
            with self.subTest(key=key):
                file = self.put('alternate-' + key, altered)
                self.stop('reconcile', 'frozen_input_bytes_changed', paths={key: file})
        file = self.put('alt-receipt.json', receipt(spare))
        self.stop('reconcile', 'frozen_input_bytes_changed',
                  paths={'xlsx': self.parent / 'alternate-xlsx', 'receipt': file})
        self.assertEqual(self.case.read_bytes(), raw)

    def test_same_count_swapped_csv_or_even_reissued_receipt_cannot_authorize_wrong_literals(self):
        different = (NEW[0], (NEW[1][0], 'Отличное название'))
        self.stop('freeze', 'xlsx_literals_differ_from_csv', paths={'csv': self.put('changed.csv', csv_bytes(different))})
        parts = xlsx.unpack(self.book)
        alternative = zip_profile(parts | {xlsx.SHEET: xlsx.expected_sheet(different)})
        new_book = self.put('wrong.xlsx', alternative)
        new_receipt = self.put('wrong-receipt.json', receipt(alternative))
        self.stop('freeze', 'xlsx_literals_differ_from_csv', paths={'xlsx': new_book, 'receipt': new_receipt})
        self.assertFalse(self.case.exists())
        self.stop('freeze', 'preparation_receipt_mismatch', paths={'xlsx': self.put('same.xlsx', zip_profile(parts))})

    def test_closed_case_digest_and_union_cannot_be_tampered(self):
        raw = self.freeze()
        doc = json.loads(raw)
        for i, value in enumerate((doc | {'mayHaveBeenSent': 1}, doc | {'mayHaveBeenSent': False},
                                   doc | {'committed': True}, doc | {'expectedCatalogSha256': '0'*64},
                                   doc | {'inputSha256': doc['inputSha256'] | {'csv': '0'*64}},
                                   doc | {'intendedRows': 3})):
            path = self.put('changed-case-' + str(i) + '.json', logic.canonical(value))
            self.stop('reconcile', ('invalid_closed_case' if i < 3 else
                                    'frozen_input_bytes_changed' if i == 4 else 'closed_case_binding_mismatch'), case=path)
        duplicate = b'{"mayHaveBeenSent":true,' + raw[1:]
        path = self.put('duplicate-case.json', duplicate)
        self.stop('reconcile', 'invalid_closed_case', case=path)
        self.assertEqual(self.case.read_bytes(), raw)

    def test_incomplete_duplicate_or_nonliteral_captures_and_nonclosed_receipts_stop(self):
        for override in ({'totalCount': True}, {'totalCount': 3}, {'complete': False}, {'sourceId': 'unexpected'},
                         {'rows': [{'code': 'ci-old-1', 'title': 'yes'}]*2},
                         {'rows': [{'id': '7', 'code': 'ci-old-1', 'title': 'yes'},
                                   {'code': 'ci-old-2', 'title': 'no'}]}):
            path = self.put('bad-capture.json', capture(OLD, BASELINE_TIME, **override))
            self.stop('freeze', 'invalid_complete_capture', paths={'baseline': path})
        invalid = b'{"complete":true,' + self.bound['baseline'].read_bytes()[1:]
        self.stop('freeze', 'invalid_complete_capture', paths={'baseline': self.put('repeat.json', invalid)})
        for raw in (receipt(self.book, prepared=True), receipt(self.book, prepared=3), receipt(self.book, baseline=0),
                    b'{"xlsxSha256":"abc","xlsxSha256":"xyz"}', b'{"preparedRows":NaN}'):
            path = self.put('bad-receipt.json', raw)
            code, out, err = self.invoke('freeze', paths={'receipt': path})
            self.assertEqual((code, out), (1, ''))
            self.assertTrue(err.startswith(logic.PREFIX))
        self.assertFalse(self.case.exists())

    def test_disjoint_small_nonempty_union(self):
        self.assertEqual(logic.CAP, fixture.capture_fixture.capture.MAX_ROWS)
        too_many = {str(i): 'synthetic' for i in range(logic.CAP-1)}
        self.stop('freeze', 'complete_union_exceeds_capture_limit',
                  paths={'baseline': self.put('large.json', capture(too_many, BASELINE_TIME))})
        self.stop('freeze', 'invalid_complete_capture',
                  paths={'baseline': self.put('empty.json', capture({}, BASELINE_TIME))})
        duplicate = OLD | {NEW[0][0]: 'same key, different title'}
        self.stop('freeze', 'baseline_intent_overlap',
                  paths={'baseline': self.put('existing.json', capture(duplicate, BASELINE_TIME))})

    def test_input_mode_symlink_hardlink_nonregular_and_no_directory_widening(self):
        path = self.bound['receipt']
        path.chmod(0o644)
        self.stop('freeze', 'private_owned_input_required')
        path.chmod(0o600)
        link = self.parent / 'sym'
        link.symlink_to(path)
        self.stop('freeze', 'private_owned_input_required', paths={'receipt': link})
        os.link(path, self.parent / 'hard')
        self.stop('freeze', 'private_owned_input_required')
        (self.parent / 'hard').unlink()
        fifo = self.parent / 'fifo'
        os.mkfifo(fifo, 0o600)
        self.stop('freeze', 'private_owned_input_required', paths={'receipt': fifo})
        self.parent.chmod(0o755)
        self.stop('freeze', 'private_owned_directory_required')
        self.parent.chmod(0o700)

    def test_one_shot_stock_test_transport_never_reads_response_body_or_resends(self):
        class NotRead:
            status = 200
            headers = Message()
            headers['Content-Type'] = 'application/json; charset=utf-8'
            closed = False

            def geturl(self):
                return fixture.BASE + fixture.stock.ROUTE

            def close(self):
                self.closed = True

            def read(self, *_):
                raise AssertionError('Deliberately unread response body')

        class Opener:
            def __init__(self):
                self.calls = []
                self.response = NotRead()

            def open(self, request, *, timeout):
                self.calls.append(request)
                return self.response

        transport = Opener()
        sender = fixture.OneShot(transport, 'synthetic-only')
        sender.upload_unread(self.book, NEW)
        self.assertTrue(transport.response.closed)
        self.assertEqual(len(transport.calls), 1)
        req, = transport.calls
        self.assertEqual(req.get_method(), 'POST')
        self.assertEqual(req.full_url, fixture.BASE + fixture.stock.ROUTE)
        self.assertEqual(req.data.count(self.book), 1)
        with self.assertRaisesRegex(ValueError, 'no replay'):
            sender.upload_unread(self.book, NEW)
        self.assertEqual(len(transport.calls), 1)

    def test_legal_literal_escapes_near_tiny_row_cap_fit_the_fixed_member_bound(self):
        rows = tuple((f'{n:02}' + "'" * 253, "'" * 255) for n in range(23))
        self.assertEqual(logic.preparation.csv_rows(csv_bytes(rows)), list(rows))
        parts = xlsx.unpack(self.book)
        sheet = xlsx.expected_sheet(rows)
        self.assertGreater(len(sheet), 64 * 1024)
        xlsx.validate(zip_profile(parts | {xlsx.SHEET: sheet}), rows)

    def test_native_full_case_is_only_wired_on_separate_owned_import_runtime(self):
        main = (HERE / 'test-school-acl.py').read_text()
        isolated = (HERE / 'pre_workbook_runtime_ci.py').read_text()
        smoke = (HERE / 'smoke-ci.sh').read_text()
        call = 'form_kind_reconcile_ci.verify_isolated(database, app, storage, Path(node), import_tmp, root,'
        self.assertNotIn('form_kind_reconcile_ci', main)
        self.assertEqual(isolated.count(call), 1)
        self.assertLess(isolated.index('form_kind_prepare_ci.exercise'), isolated.index(call))
        old_stop = smoke.index("Verified independent HTTPS log read after NocoBase stop")
        prior_port_free = smoke.index('sudo systemctl stop "$gateway_unit"', old_stop)
        late = smoke.index('python3 "$source_dir/period_lifecycle_ci.py"', prior_port_free)
        between = smoke[prior_port_free:late]
        self.assertIn("gateway_unit=''", between)
        self.assertNotIn('gateway.py', between)
        self.assertNotIn('18443', between)

    def test_exact_tls_gateway_method_and_owned_service_guard(self):
        app = Path('/opt/otkrytie-v2-ci.ABC123/period-lifecycle/pre-workbook/app')
        props = {b'ActiveState': b'active', b'MainPID': b'123', b'User': b'1000', b'ProtectSystem': b'strict',
                 b'WorkingDirectory': os.fsencode(app), b'ReadWritePaths': os.fsencode(app.parent)}
        self.assertTrue(fixture.admitted_unit(props, app, 1000, 'runner'))
        for field, bad in ((b'ReadWritePaths', b'/opt'), (b'WorkingDirectory', b'/opt/otkrytie-v2-ci.ABC123/app'),
                           (b'User', b'root'), (b'ActiveState', b'dead'), (b'ProtectSystem', b'full')):
            with self.subTest(field=field):
                self.assertFalse(fixture.admitted_unit(props | {field: bad}, app, 1000, 'runner'))
        config = fixture.gateway_config(app.parent / 'isolated-tls')
        self.assertIn('listen 127.0.0.1:18443 ssl;', config)
        self.assertIn('location / { return 404; }', config)
        self.assertIn('proxy_next_upstream off;', config)
        self.assertNotIn('http://127.0.0.1:13000', config)
        for method, routes in (('GET', fixture.GET_ROUTES), ('POST', fixture.POST_ROUTES)):
            for route in routes:
                self.assertIn(f'location = {route} {{ if ($request_method != {method})', config)
            self.assertEqual(config.count(f'$request_method != {method}'), len(routes))
        self.assertEqual(config.count('proxy_pass http://127.0.0.1:13003;'),
                         len(fixture.GET_ROUTES) + len(fixture.POST_ROUTES))


if __name__ == '__main__':
    unittest.main()
