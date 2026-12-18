"""Подготовить XLSX для штатного импорта справочника форм обучения. Офлайн."""
import argparse
from contextlib import contextmanager
import csv
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import unicodedata
import zipfile


COLLECTION = 'schoolEducationFormKinds'
FORMAT = 'school-education-form-kind-inventory-v1'
HEADERS = ('Код', 'Название')
MAX_ROWS, MAX_BASELINE = 100, 500
MAX_CSV, MAX_INVENTORY, MAX_XLSX = 32 * 1024, 512 * 1024, 128 * 1024
PARTS = frozenset({
    '[Content_Types].xml', '_rels/.rels', 'docProps/core.xml', 'docProps/app.xml',
    'xl/workbook.xml', 'xl/_rels/workbook.xml.rels', 'xl/styles.xml',
    'xl/theme/theme1.xml', 'xl/worksheets/sheet1.xml',
})
CSV_FIELD = r'(?:[^";\r\n]*|"(?:[^"\r\n]|"")*")'
CSV_PAIR = re.compile(CSV_FIELD + ';' + CSV_FIELD)
EXCEL_ESCAPE = re.compile(r'_x[0-9a-f]{4}_', re.I | re.ASCII)
UTC = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
WRITER = Path(__file__).with_name('write_edu_form_kinds.cjs')
REFUSAL = 'EDU XLSX preparation refused: '


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, REFUSAL + 'invalid_arguments\n')


def version_of(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def bounded_read(path, limit, name):
    # Never follow a final symlink or block on a special input. Consume and
    # check one descriptor rather than doing independent reads by filename.
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1,
                    name + '_not_owned_regular_file')
            require(0 < info.st_size <= limit, name + '_size_limit')
            data = stream.read(limit + 1)
            require(len(data) == info.st_size and version_of(os.fstat(stream.fileno())) == version_of(info),
                    name + '_changed_during_read')
            return data
    except OSError:
        raise Refused(name + '_read_failed') from None


def literal(value):
    require(type(value) is str and 0 < len(value) <= 255 and value == value.strip()
            and all(unicodedata.category(char)[0] != 'C' and unicodedata.category(char) not in ('Zl', 'Zp')
                    for char in value), 'nonliteral_cell')
    # The NFKC view is only a protective prefix check. Never compare codes,
    # normalize cells or write a modified value using this view.
    lead = unicodedata.normalize('NFKC', value).lstrip()
    require(lead and lead[0] not in '=+-@', 'formula_like_cell')
    require(not EXCEL_ESCAPE.search(value), 'reserved_excel_escape')
    return value


def csv_rows(raw):
    try:
        # One leading UTF-8 byte-order signature may be present; it is not
        # a cell. A BOM anywhere else fails the literal/control checks.
        whole = raw.decode('utf-8-sig').replace('\r\n', '\n')
        lines = whole.removesuffix('\n').split('\n')
    except UnicodeError:
        raise Refused('invalid_utf8_csv') from None
    require(lines[0] == ';'.join(HEADERS), 'unexpected_csv_header')
    require(0 < len(lines) - 1 <= MAX_ROWS, 'csv_row_limit')
    result, seen = [], set()
    for line in lines[1:]:
        # csv.reader(strict=True) alone accepts a quote inside an unquoted
        # field. Enforce the two-column grammar and exclude multiline cells.
        require(CSV_PAIR.fullmatch(line), 'invalid_csv_record')
        try:
            code, title = next(csv.reader([line], delimiter=';', strict=True))
        except (csv.Error, ValueError, StopIteration):
            raise Refused('invalid_csv_record') from None
        code, title = literal(code), literal(title)
        require(code not in seen, 'duplicate_csv_code')
        seen.add(code)
        result.append((code, title))
    return result


def inventory_codes(raw):
    def unique(items):
        fields = dict(items)
        if len(fields) != len(items):
            raise ValueError('duplicate key')
        return fields

    def malformed(_):
        raise ValueError('non-JSON constant')

    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=malformed)
        if (not isinstance(doc, dict)
                or doc.keys() != {'format', 'collection', 'dataSource', 'capturedAtUtc', 'complete', 'totalCount', 'rows'}
                or doc['format'] != FORMAT or doc['collection'] != COLLECTION or doc['dataSource'] != 'main'
                or type(doc['capturedAtUtc']) is not str or not UTC.fullmatch(doc['capturedAtUtc'])):
            raise ValueError('inventory envelope')
        datetime.fromisoformat(doc['capturedAtUtc'][:-1] + '+00:00')
    except (ValueError, UnicodeError, RecursionError):
        raise Refused('invalid_catalog_inventory') from None
    rows, total = doc['rows'], doc['totalCount']
    require(doc['complete'] is True and type(total) is int and isinstance(rows, list)
            and 0 <= total == len(rows) <= MAX_BASELINE, 'incomplete_catalog_inventory')
    codes = set()
    for row in rows:
        require(isinstance(row, dict) and row.keys() == {'code', 'title'}, 'invalid_catalog_inventory')
        code = literal(row['code'])
        literal(row['title'])
        require(code not in codes, 'duplicate_inventory_code')
        codes.add(code)
    return codes


def check_zip(blob):
    require(type(blob) is bytes and 0 < len(blob) <= MAX_XLSX, 'unexpected_xlsx_package')
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            parts = archive.infolist()
            require(len(parts) == len(PARTS) and {p.filename for p in parts} == PARTS
                    and all(p.file_size > 0 for p in parts) and sum(p.file_size for p in parts) <= 2 * MAX_XLSX
                    and archive.testzip() is None, 'unexpected_xlsx_package')
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError, NotImplementedError):
        raise Refused('unexpected_xlsx_package') from None


def workbook(rows, app):
    node = shutil.which('node')
    require(node and os.path.isabs(node), 'pinned_node_unavailable')
    try:
        # Only the two bundled packages are loaded; no launcher, credentials,
        # ambient Node loader/search overrides, installation or app request.
        process = subprocess.run([node, str(WRITER.resolve()), str(app.resolve(strict=True))],
                                 input=json.dumps([HEADERS, *rows], ensure_ascii=True).encode('ascii'),
                                 env={'PATH': os.defpath, 'LANG': 'C.UTF-8', 'TZ': 'UTC'},
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20, check=False)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        raise Refused('pinned_workbook_generation_failed') from None
    require(process.returncode == 0, 'pinned_workbook_generation_failed')
    check_zip(process.stdout)
    return process.stdout


@contextmanager
def private_output(path):
    require(path.suffix == '.xlsx' and not path.name.startswith('.'), 'invalid_xlsx_output')
    try:
        require(path.parent.resolve(strict=True) == path.parent.absolute(), 'private_output_directory_required')
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, RuntimeError):
        raise Refused('private_output_directory_required') from None
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                'private_output_directory_required')
        try:
            os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused('output_exists')
        yield directory, path.name
    finally:
        os.close(directory)


def publish(directory, name, blob):
    stage = '.education-form-kinds-' + secrets.token_hex(16)
    staged = linked = False
    try:
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=directory)
        staged = True
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            # Atomic no-replace even if a file or dangling symlink appeared
            # after the preliminary check. The final name is never partial.
            os.link(stage, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        except FileExistsError:
            raise Refused('output_exists') from None
        linked = True
        os.unlink(stage, dir_fd=directory)
        staged = False
        os.fsync(directory)
    except OSError:
        raise Refused('output_published_sync_uncertain' if linked else 'output_write_failed') from None
    finally:
        if staged:
            try:
                os.unlink(stage, dir_fd=directory)
            except OSError:
                pass  # Never remove the destination or an outside contender.


def main(argv=None):
    parser = Parser(prog='prepare_edu_form_kinds.py', description=__doc__, allow_abbrev=False)
    parser.add_argument('--csv', type=Path, required=True)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--reviewed-complete-catalog', action='store_true', required=True,
                        help='Подтвердить сверку полного снимка того же справочника перед подготовкой')
    args = parser.parse_args(argv)
    try:
        rows = csv_rows(bounded_read(args.csv, MAX_CSV, 'csv'))
        existing = inventory_codes(bounded_read(args.inventory, MAX_INVENTORY, 'inventory'))
        require(not any(code in existing for code, _ in rows), 'code_already_in_inventory')
        with private_output(args.output) as (directory, name):
            blob = workbook(rows, args.app)
            publish(directory, name, blob)
    except Refused as exc:
        print(REFUSAL + str(exc), file=sys.stderr)
        return 1
    except OSError:
        print(REFUSAL + 'local_io_failed', file=sys.stderr)
        return 1
    print(json.dumps({'preparedRows': len(rows), 'reviewedInventoryRows': len(existing),
                      'xlsxSha256': hashlib.sha256(blob).hexdigest()}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
