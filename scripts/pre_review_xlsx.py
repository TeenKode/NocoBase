"""Write one private fixed-layout review workbook from the verified PRE restore."""
import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

try:
    import fcntl
except ImportError:  # The public command refuses non-Linux platforms.
    fcntl = None

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as pre
import pre_report_cell
import prepare_edu_form_kinds as output


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'examples/report-catalog/pre-review-xlsx-v1/template.xlsx'
TEMPLATE_LIMIT = 32_768
TEMPLATE_SHA = 'f3ce95fa1bf0fd8bae12e24b6fd9b25341f5778cb3a71d2fb951b9df28486d43'
WRITER = Path(__file__).with_name('write_pre_review_template.cjs')
MAX_COUNT = 2_147_483_647  # The existing synthetic workbook guard; exact in Excel.

# Authenticated v0.1.56 signed archive, ./runtime/bin/node. It is the
# official setup-node Linux x64 Node v24.22.3 binary, never a PATH candidate.
NODE_LEN = 126_891_984
NODE_SHA = 'a7ec1b37e6ff9d187e4198c5b6df9a4eb1c74dd31804fb3bac55cc4ceca1ac01'
# Linux <linux/fcntl.h> ABI. Some Python builds lack the symbolic seals.
F_ADD_SEALS, F_GET_SEALS = 1033, 1034
REQUIRED_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008  # seal, shrink, grow, write
CREATE_FIXED_FIXTURE = 0xffffffff
PREFIX = 'PRE review workbook refused: '
PLUGIN = Path('node_modules/@nocobase/plugin-action-import')
EXCELJS = PLUGIN / 'dist/node_modules/exceljs'
BUNDLE = EXCELJS / 'dist/exceljs.min.js'
# This is the already installed stock importer dependency, not a separate runtime.
RUNTIME_PINS = {
    PLUGIN / 'package.json': (2016, 'f1269301ff94a235afdbe12f8731c479f5969db31dbd5cffbad035eae6aecfd4'),
    EXCELJS / 'package.json': (3911, '0090d014f4ea9a1468fcddfb695e8f9fa04ca77619b90224083436ee6ecaff32'),
    BUNDLE: (947702, '7e49da68588e250dbb8bba190d2caa8ab3787cc0284bda1d8b2f805c4df742c9'),
}
PRE_RECEIPT = {
    'basis': 'internal-synthetic-pre-cell-preview-v1',
    'formCode': 'INTERNAL-PRE-SYNTHETIC', 'formVersion': 'pre-cell-v1',
    'section': 'PRE', 'rowCode': 'ENROLLED', 'columnCode': 'ACTUAL',
    'catalogSha256': 'f608021c998a896d9b8ca1326fab2f8227e70c3554c278b44c969700052bbec5',
    'publicPreQuerySha256': '858d1a5fc0c6239ae8fb0c6255cf017a02f506f72c45da60fa5219de98944260',
}
SHEET = 'Сверка PRE'
SLOT = 'C6'
LABELS = {
    'B2': 'Синтетическая сверка, не 85‑К',
    'B3': SHEET,
    'B5': 'Версия шаблона: 1',
    'B6': 'Число зачисленных на выбранную дату, чел.',
}
SHEET_XML = 'xl/worksheets/sheet1.xml'
PARTS = {
    '[Content_Types].xml', '_rels/.rels', 'docProps/app.xml', 'docProps/core.xml',
    'xl/_rels/workbook.xml.rels', 'xl/sharedStrings.xml', 'xl/styles.xml', 'xl/theme/theme1.xml',
    'xl/workbook.xml', SHEET_XML,
}
DIRS = {'_rels/', 'docProps/', 'xl/', 'xl/_rels/', 'xl/theme/', 'xl/worksheets/'}
MAIN = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
OFFICE = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
PACK = 'http://schemas.openxmlformats.org/package/2006/relationships'
CORE = '{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}'
DUBLIN = '{http://purl.org/dc/elements/1.1/}'
TERMS = '{http://purl.org/dc/terms/}'
TYPE_NS = '{http://schemas.openxmlformats.org/package/2006/content-types}'
DOC_TYPE = 'application/vnd.openxmlformats-officedocument.'
ROOT_RELS = [
    ('rId1', OFFICE + 'officeDocument', 'xl/workbook.xml'),
    ('rId2', PACK + '/metadata/core-properties', 'docProps/core.xml'),
    ('rId3', OFFICE + 'extended-properties', 'docProps/app.xml'),
]
BOOK_RELS = [
    ('rId1', OFFICE + 'styles', 'styles.xml'),
    ('rId2', OFFICE + 'theme', 'theme/theme1.xml'),
    ('rId3', OFFICE + 'sharedStrings', 'sharedStrings.xml'),
    ('rId4', OFFICE + 'worksheet', 'worksheets/sheet1.xml'),
]
TYPES = {
    ('Default', 'rels', 'application/vnd.openxmlformats-package.relationships+xml'),
    ('Default', 'xml', 'application/xml'),
    # ExcelJS advertises this unused default; no VML part is admitted.
    ('Default', 'vml', DOC_TYPE + 'vmlDrawing'),
    ('Override', '/docProps/core.xml', 'application/vnd.openxmlformats-package.core-properties+xml'),
    ('Override', '/docProps/app.xml', DOC_TYPE + 'extended-properties+xml'),
    ('Override', '/xl/workbook.xml', DOC_TYPE + 'spreadsheetml.sheet.main+xml'),
    ('Override', '/xl/theme/theme1.xml', DOC_TYPE + 'theme+xml'),
    ('Override', '/xl/styles.xml', DOC_TYPE + 'spreadsheetml.styles+xml'),
    ('Override', '/xl/sharedStrings.xml', DOC_TYPE + 'spreadsheetml.sharedStrings+xml'),
    ('Override', '/' + SHEET_XML, DOC_TYPE + 'spreadsheetml.worksheet+xml'),
}


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, PREFIX + 'invalid_arguments\n')


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def pinned_bytes(path, cap, digest, problem, *, exact_size=None):
    # Read one regular file from the specified pinned tree, never a symlink,
    # device, blocking input, mutable file, or arbitrary-size member.
    def snapshot(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)

    try:
        require(path.absolute() == path.resolve(strict=True), problem)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(path, flags), 'rb') as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and 0 < before.st_size <= cap, problem)
            blob = stream.read(cap + 1)
            require(len(blob) == before.st_size and snapshot(os.fstat(stream.fileno())) == snapshot(before), problem)
    except (OSError, RuntimeError):
        raise Refused(problem) from None
    require((exact_size is None or len(blob) == exact_size) and sha(blob) == digest, problem)
    return blob


def vendor(app):
    return {part: pinned_bytes(app / part, size, digest, 'stock_exceljs_mismatch', exact_size=size)
            for part, (size, digest) in RUNTIME_PINS.items()}


def unpack(blob, *, worker=False):
    require(type(blob) is bytes and 0 < len(blob) <= TEMPLATE_LIMIT, 'unexpected_xlsx_package')
    try:
        with zipfile.ZipFile(io.BytesIO(blob), 'r') as archive:
            allowed = PARTS | DIRS if worker else PARTS
            entries = archive.infolist()
            require(len(entries) == len(allowed) and {i.filename for i in entries} == allowed
                    and not archive.comment and sum(i.file_size for i in entries) <= TEMPLATE_LIMIT
                    and all(not i.flag_bits & 1 and not i.extra and not i.comment
                            and i.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED)
                            and (i.file_size == 0 if i.is_dir() else 0 < i.file_size <= 16384)
                            for i in entries), 'unexpected_xlsx_package')
            return {name: archive.read(name) for name in sorted(PARTS)}
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
        raise Refused('unexpected_xlsx_package') from None


def canonical_package(parts):
    """Deterministic ZIP envelope: approved parts, sorted, no path metadata or clock."""
    require(set(parts) == PARTS, 'unexpected_xlsx_package')
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, mode='w', compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(PARTS):
            entry = zipfile.ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(entry, parts[name])
    data = stream.getvalue()
    require(len(data) <= TEMPLATE_LIMIT, 'unexpected_xlsx_package')
    return data


def xml(blob):
    try:
        text = blob.decode('utf-8')
        # Only the ordinary XML declaration is allowed. Reject DTD, comments,
        # alternate processing instructions, entity declarations and CDATA.
        require(text.startswith('<?xml ') and '?>' in text, 'unexpected_xlsx_layout')
        tail = text.split('?>', 1)[1]
        require('<!' not in tail and '<?' not in tail, 'unexpected_xlsx_layout')
        return ET.fromstring(text)
    except (UnicodeError, ET.ParseError):
        raise Refused('unexpected_xlsx_layout') from None


def relationships(part, expected):
    rows = xml(part)
    ns = '{' + PACK + '}'
    require(rows.tag == ns + 'Relationships' and not rows.attrib and len(rows) == len(expected),
            'unexpected_xlsx_layout')
    for current, (key, kind, where) in zip(rows, expected, strict=True):
        require(current.tag == ns + 'Relationship' and len(current) == 0
                and current.attrib == {'Id': key, 'Type': kind, 'Target': where},
                'unexpected_xlsx_layout')


def content_types(part):
    manifest = xml(part)
    actual = []
    for item in manifest:
        require(item.tag in (TYPE_NS + 'Default', TYPE_NS + 'Override') and not len(item),
                'unexpected_xlsx_layout')
        mode = item.tag.removeprefix(TYPE_NS)
        name = 'Extension' if mode == 'Default' else 'PartName'
        require(item.attrib.keys() == {name, 'ContentType'}, 'unexpected_xlsx_layout')
        actual.append((mode, item.attrib[name], item.attrib['ContentType']))
    require(manifest.tag == TYPE_NS + 'Types' and not manifest.attrib
            and len(actual) == len(TYPES) and set(actual) == TYPES, 'unexpected_xlsx_layout')


def static_layout(parts):
    relationships(parts['_rels/.rels'], ROOT_RELS)
    relationships(parts['xl/_rels/workbook.xml.rels'], BOOK_RELS)
    content_types(parts['[Content_Types].xml'])
    book = xml(parts['xl/workbook.xml'])
    require(book.tag == MAIN + 'workbook'
            and [node.tag for node in book] == [MAIN + key for key in ('fileVersion', 'workbookPr', 'sheets', 'calcPr')],
            'unexpected_xlsx_layout')
    sheets = book.find(MAIN + 'sheets')
    require(len(sheets) == 1 and len(sheets[0]) == 0 and sheets[0].tag == MAIN + 'sheet'
            and sheets[0].attrib == {'name': SHEET, 'sheetId': '1', 'state': 'visible',
                                     '{' + OFFICE.rstrip('/') + '}id': 'rId4'}, 'unexpected_xlsx_layout')
    strings = xml(parts['xl/sharedStrings.xml'])
    require(strings.tag == MAIN + 'sst' and strings.attrib == {'count': '4', 'uniqueCount': '4'}
            and len(strings) == len(LABELS)
            and all(si.tag == MAIN + 'si' and not si.attrib and len(si) == 1
                    and si[0].tag == MAIN + 't' and not si[0].attrib and not len(si[0]) and si[0].text == label
                    for si, label in zip(strings, LABELS.values(), strict=True)), 'unexpected_xlsx_layout')
    core = xml(parts['docProps/core.xml'])
    terms_type = {'{http://www.w3.org/2001/XMLSchema-instance}type': 'dcterms:W3CDTF'}
    metadata = {
        DUBLIN + 'creator': ('PRE', {}), CORE + 'lastModifiedBy': ('PRE', {}),
        **{DUBLIN + k: (None, {}) for k in ('title', 'subject', 'description')},
        **{CORE + k: (None, {}) for k in ('keywords', 'category')},
        **{TERMS + k: ('2026-01-01T00:00:00Z', terms_type) for k in ('created', 'modified')},
    }
    require(core.tag == CORE + 'coreProperties' and not core.attrib and len(core) == len(metadata)
            and {child.tag: (child.text, child.attrib) for child in core} == metadata
            and all(not len(child) for child in core), 'unexpected_xlsx_layout')


def worksheet(parts, value):
    sheet = xml(parts[SHEET_XML])
    expected_nodes = ('sheetPr', 'dimension', 'sheetViews', 'sheetFormatPr', 'cols',
                      'sheetData', 'pageMargins', 'pageSetup')
    require(sheet.tag == MAIN + 'worksheet' and [i.tag for i in sheet] == [MAIN + n for n in expected_nodes]
            and sheet.find(MAIN + 'dimension').attrib == {'ref': 'B2:C6'}, 'unexpected_xlsx_layout')
    rows = sheet.find(MAIN + 'sheetData')
    require([r.get('r') for r in rows] == ['2', '3', '5', '6']
            and all(r.tag == MAIN + 'row' and 'hidden' not in r.attrib for r in rows),
            'unexpected_xlsx_layout')
    expected = ['B2', 'C2', 'B3', 'B5', 'B6', SLOT]
    cells = list(sheet.iter(MAIN + 'c'))
    require([c.get('r') for c in cells] == expected and
            [[c.get('r') for c in r] for r in rows] == [['B2', 'C2'], ['B3'], ['B5'], ['B6', SLOT]],
            'unexpected_xlsx_layout')
    label_indices = {key: str(i) for i, key in enumerate(LABELS)}
    for cell, where in zip(cells, expected, strict=True):
        if where in label_indices:
            require(cell.get('t') == 's' and len(cell) == 1 and cell[0].tag == MAIN + 'v'
                    and not cell[0].attrib and not len(cell[0]) and cell[0].text == label_indices[where],
                    'unexpected_xlsx_layout')
        else:
            # No t attribute means native numeric type, and a styled blank
            # cell has no value node at all. Zero is never missing or text.
            expected_children = int(where == SLOT and value is not None)
            require(cell.attrib.keys() == {'r', 's'} and len(cell) == expected_children,
                    'unexpected_xlsx_layout')
            if expected_children:
                number = cell[0]
                require(number.tag == MAIN + 'v' and not number.attrib and not len(number)
                        and number.text == str(value), 'unexpected_xlsx_layout')
                cell.remove(number)
    return ET.tostring(sheet, encoding='utf-8')


def load_template():
    # Crucially, no ZIP/XML parser or renderer sees it until the pin passes.
    raw = pinned_bytes(TEMPLATE, TEMPLATE_LIMIT, TEMPLATE_SHA, 'pinned_template_mismatch')
    parts = unpack(raw)
    static_layout(parts)
    worksheet(parts, None)
    require(canonical_package(parts) == raw, 'unexpected_xlsx_package')
    return raw, parts


def validated_count(doc):
    require(isinstance(doc, dict) and doc.keys() == PRE_RECEIPT.keys() | {'value'}
            and all(doc[key] == value for key, value in PRE_RECEIPT.items()), 'unexpected_pre_receipt')
    count = doc['value']
    require(type(count) is int and 0 <= count <= MAX_COUNT, 'pre_count_not_exact_in_workbook')
    return count


@contextmanager
def sealed_node(path):
    """Authenticate the exact non-root Node input, then execute only sealed bytes."""
    require(fcntl is not None and hasattr(os, 'memfd_create') and hasattr(os, 'uname')
            and (os.uname().sysname, os.uname().machine) == ('Linux', 'x86_64'),
            'pinned_node_platform_unsupported')

    def identity(info):
        return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns

    try:
        require(path.is_absolute() and path.resolve(strict=True) == path, 'pinned_node_mismatch')
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except (OSError, RuntimeError):
        raise Refused('pinned_node_mismatch') from None

    memory = executable = None
    try:
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_size == NODE_LEN
                    and bool(before.st_mode & 0o111)
                    and os.access(f'/proc/self/fd/{descriptor}', os.X_OK), 'pinned_node_mismatch')
            lead = os.read(descriptor, 64)
            # ELF64, little-endian, current ELF, executable AMD64. Verify
            # the whole official byte stream even when these fields match.
            require(len(lead) == 64 and lead[:7] == b'\x7fELF\x02\x01\x01'
                    and lead[16:20] == b'\x02\x00\x3e\x00', 'pinned_node_mismatch')
        except OSError:
            raise Refused('pinned_node_mismatch') from None
        try:
            memory = os.memfd_create('verified-pre-review-node', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            running_sha = hashlib.sha256()
            remaining = NODE_LEN
            chunk = lead
            while remaining:
                require(0 < len(chunk) <= remaining, 'pinned_node_mismatch')
                remaining -= len(chunk)
                running_sha.update(chunk)
                view = memoryview(chunk)
                while view:
                    sent = os.write(memory, view)
                    require(sent > 0, 'sealed_node_unavailable')
                    view = view[sent:]
                if remaining:
                    chunk = os.read(descriptor, min(remaining, 1 << 20))
            require(not os.read(descriptor, 1) and identity(os.fstat(descriptor)) == identity(before)
                    and running_sha.hexdigest() == NODE_SHA
                    and os.fstat(memory).st_size == NODE_LEN, 'pinned_node_mismatch')
            os.fchmod(memory, 0o500)
            fcntl.fcntl(memory, F_ADD_SEALS, REQUIRED_SEALS)
            executable = os.open(f'/proc/self/fd/{memory}', os.O_RDONLY | os.O_CLOEXEC)
            # The intentional procfd reference can only reopen our own
            # sealed inode. Keep no writable descriptor when executing it.
            require(identity(os.fstat(executable)) == identity(os.fstat(memory))
                    and (fcntl.fcntl(executable, F_GET_SEALS) & REQUIRED_SEALS) == REQUIRED_SEALS
                    and (fcntl.fcntl(executable, fcntl.F_GETFL) & os.O_ACCMODE) == os.O_RDONLY,
                    'sealed_node_unavailable')
            os.close(memory)
            memory = None
            # Check the actual sealed object as well as the input stream.
            # No byte can change after this second, authoritative hash.
            with os.fdopen(os.dup(executable), 'rb') as immutable:
                immutable.seek(0)
                require(hashlib.file_digest(immutable, 'sha256').hexdigest() == NODE_SHA,
                        'pinned_node_mismatch')
        except (AttributeError, OSError):
            raise Refused('sealed_node_unavailable') from None
        yield executable
    finally:
        for fd in (executable, memory, descriptor):
            if fd is not None:
                os.close(fd)


def worker(app, node, value, template):
    stock = vendor(app)[BUNDLE]
    require(WRITER.resolve(strict=True) == WRITER.absolute(), 'pinned_exceljs_failed')
    packed = struct.pack('>II', value, len(template)) + stock + template
    with sealed_node(node) as fd:
        try:
            generated = subprocess.run([f'/proc/self/fd/{fd}', str(WRITER)], input=packed,
                                       pass_fds=(fd,), env={'PATH': os.defpath, 'LANG': 'C.UTF-8', 'TZ': 'UTC'},
                                       capture_output=True, timeout=20, check=False)
        except OSError:
            raise Refused('sealed_node_execution_unavailable') from None
        except subprocess.SubprocessError:
            raise Refused('pinned_exceljs_failed') from None
    require(generated.returncode == 0 and not generated.stderr, 'pinned_exceljs_failed')
    return unpack(generated.stdout, worker=True)


def rebuilt_template(app, node):
    """Developer verification only. Main has no template generation option."""
    candidate = worker(app, node, CREATE_FIXED_FIXTURE, b'')
    static_layout(candidate)
    worksheet(candidate, None)
    return canonical_package(candidate)


def verified_artifact(original, rendered, value):
    # Every non-sheet payload stays byte-identical, including metadata,
    # strings, styles and all internal relationships. The sole sheet
    # difference is one literal value in the previously blank C6 cell.
    require(set(original) == set(rendered) == PARTS and
            all(original[key] == rendered[key] for key in PARTS - {SHEET_XML}),
            'unexpected_xlsx_layout')
    require(type(value) is int and 0 <= value <= MAX_COUNT, 'pre_count_not_exact_in_workbook')
    require(worksheet(original, None) == worksheet(rendered, value), 'unexpected_xlsx_layout')
    # A semantic XML reader can discard e.g. unused namespace definitions.
    # Publish only if reversing the one actual numeric cell restores every
    # raw worksheet byte of the already authenticated untouched template.
    blank = b'<c r="C6" s="4"/>'
    numeric = b'<c r="C6" s="4"><v>' + str(value).encode('ascii') + b'</v></c>'
    sheet = rendered[SHEET_XML]
    require(original[SHEET_XML].count(blank) == 1 and sheet.count(numeric) == 1
            and sheet.replace(numeric, blank, 1) == original[SHEET_XML], 'unexpected_xlsx_layout')
    return canonical_package(rendered)


def main(argv=None):
    parser = Parser(prog='pre_review_xlsx.py', description=__doc__, allow_abbrev=False)
    pre.add_local_snapshot_arguments(parser)
    parser.add_argument('--verified-synthetic-restore', action='store_true', required=True)
    parser.add_argument('--draft-id', required=True, type=pre.exact_id)
    parser.add_argument('--form-definition-id', required=True, type=pre.exact_id)
    parser.add_argument('--year-id', required=True, type=pre.exact_id)
    parser.add_argument('--observed-on', required=True, type=pre.calendar_date)
    parser.add_argument('--app', required=True, type=Path)
    parser.add_argument('--node', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        with output.private_output(args.output) as (directory, name):
            raw, original = load_template()
            try:
                # Use the actual .56 typed result; no JSON intake, backfill
                # or substitute computation. Unknown never becomes zero.
                count = validated_count(pre_report_cell.preview(args))
            except pre.Refused:
                raise Refused('pre_cell_unavailable') from None
            product = verified_artifact(original, worker(args.app, args.node, count, raw), count)
            output.publish(directory, name, product)
    except (Refused, output.Refused) as exc:
        print(PREFIX + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError):
        print(PREFIX + 'local_io_failed', file=sys.stderr)
        return 1
    print(json.dumps({'templateVersion': 1, 'xlsxSha256': sha(product)}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
