"""Зафиксировать входы или сверить неизвестный исход импорта. Только офлайн."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import edu_form_kind_import_xlsx as xlsx
import prepare_edu_form_kinds as preparation


FORMAT = 'school-education-form-kind-may-have-been-sent-v1'
COLLECTION, DATA_SOURCE = preparation.COLLECTION, 'main'
CAP = 24  # Same fixed complete single-page admission as .62.
MAX_CASE, MAX_RECEIPT = 4096, 1024
MAX_CAPTURE_AGE = timedelta(minutes=15)
LIMITS = {'baseline': preparation.MAX_INVENTORY, 'csv': preparation.MAX_CSV,
          'xlsx': preparation.MAX_XLSX, 'receipt': MAX_RECEIPT}
PREFIX = 'EDU import reconciliation STOP (do not resend): '
HASH = re.compile(r'[0-9a-f]{64}')
FROZEN = 'mayHaveBeenSent'
MATCH = 'current_match_do_not_resend'


class Refused(ValueError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, PREFIX + 'invalid_or_unverified_arguments\n')


def require(ok, why):
    if not ok:
        raise Refused(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def now_utc():
    return datetime.now(timezone.utc).replace(microsecond=0)


@contextmanager
def directory(path):
    why = 'private_owned_directory_required'
    try:
        absolute = path.absolute()
        require(absolute == path.resolve(strict=True), why)
        fd = os.open(absolute, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, RuntimeError):
        raise Refused(why) from None
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, why)
        yield fd
    finally:
        os.close(fd)


def read(path, limit):
    """Use one checked private descriptor; hash precisely the bytes parsed."""
    why = 'private_owned_input_required'
    require(path.name and path.name not in ('.', '..'), why)
    try:
        with directory(path.parent) as folder:
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
            with os.fdopen(os.open(path.name, flags, dir_fd=folder), 'rb') as stream:
                before = os.fstat(stream.fileno())
                require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                        and stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1, why)
                require(0 < before.st_size <= limit, 'input_size_limit')
                blob = stream.read(limit + 1)
                require(len(blob) == before.st_size and preparation.version_of(os.fstat(stream.fileno()))
                        == preparation.version_of(before), 'input_changed_during_read')
                return blob
    except OSError:
        raise Refused(why) from None


def json_document(raw, reason):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError('duplicate')
        return result

    def forbidden(_):
        raise ValueError('unexpected number')

    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                          parse_constant=forbidden, parse_float=forbidden)
        require(type(data) is dict, reason)
        return data
    except (ValueError, RecursionError):
        raise Refused(reason) from None


def canonical(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
            .encode('utf-8') + b'\n')


def utc(value, reason):
    require(type(value) is str and preparation.UTC.fullmatch(value), reason)
    try:
        return datetime.fromisoformat(value[:-1] + '+00:00')
    except ValueError:
        raise Refused(reason) from None


def capture(raw):
    # Same compact UTF-8 shape emitted by the .62 operator command. This
    # checks format, count and literals; it cannot verify how the JSON arose.
    why = 'invalid_complete_capture'
    doc = json_document(raw, why)
    require(doc.keys() == {'format', 'collection', 'dataSource', 'capturedAtUtc', 'complete', 'totalCount', 'rows'}
            and doc['format'] == preparation.FORMAT and doc['collection'] == COLLECTION
            and doc['dataSource'] == DATA_SOURCE and doc['complete'] is True
            and type(doc['rows']) is list and type(doc['totalCount']) is int
            and 1 <= doc['totalCount'] == len(doc['rows']) <= CAP, why)
    captured = utc(doc['capturedAtUtc'], why)
    exact = {}
    for row in doc['rows']:
        require(type(row) is dict and row.keys() == {'code', 'title'}, why)
        code, title = preparation.literal(row['code']), preparation.literal(row['title'])
        require(code not in exact, why)
        exact[code] = title
    require(raw == canonical(doc), why)
    return captured, exact


def recent(earlier, later, reason):
    require(timedelta(0) <= later - earlier <= MAX_CAPTURE_AGE, reason)


def inputs(args):
    # No later digest pass by pathname: native parsers and all binding hashes
    # see the same already bounded bytes, exactly once per role.
    raw = {key: read(getattr(args, key), size) for key, size in LIMITS.items()}
    return raw, {key: sha(blob) for key, blob in raw.items()}


def validate_inputs(raw, hashes):
    captured, existing = capture(raw['baseline'])
    intended = preparation.csv_rows(raw['csv'])
    require(not existing.keys() & {key for key, _ in intended}, 'baseline_intent_overlap')
    require(1 <= len(existing) + len(intended) <= CAP, 'complete_union_exceeds_capture_limit')
    receipt = json_document(raw['receipt'], 'invalid_preparation_receipt')
    expected = {'preparedRows': len(intended), 'reviewedInventoryRows': len(existing), 'xlsxSha256': hashes['xlsx']}
    require(type(receipt.get('preparedRows')) is int and type(receipt.get('reviewedInventoryRows')) is int
            and receipt == expected
            and raw['receipt'] == (json.dumps(expected, sort_keys=True) + '\n').encode('ascii'),
            'preparation_receipt_mismatch')
    xlsx.validate(raw['xlsx'], tuple(intended))
    return captured, existing, dict(intended)


def record(issued, hashes, existing, intended):
    return {
        'format': FORMAT, 'collection': COLLECTION, 'dataSource': DATA_SOURCE, FROZEN: True,
        'recordedAtUtc': issued.strftime('%Y-%m-%dT%H:%M:%SZ'),
        'inputSha256': hashes, 'baselineRows': len(existing), 'intendedRows': len(intended),
        'expectedCatalogSha256': sha(canonical(existing | intended)),
    }


def load_record(raw):
    why = 'invalid_closed_case'
    value = json_document(raw, why)
    require(value.keys() == {'format', 'collection', 'dataSource', FROZEN, 'recordedAtUtc',
                             'inputSha256', 'baselineRows', 'intendedRows', 'expectedCatalogSha256'}
            and value['format'] == FORMAT and value['collection'] == COLLECTION
            and value['dataSource'] == DATA_SOURCE and value[FROZEN] is True
            and all(type(value[key]) is int and 0 < value[key] < CAP for key in ('baselineRows', 'intendedRows'))
            and value['baselineRows'] + value['intendedRows'] <= CAP
            and type(value['inputSha256']) is dict and value['inputSha256'].keys() == LIMITS.keys()
            and all(type(x) is str and HASH.fullmatch(x)
                    for x in (*value['inputSha256'].values(), value['expectedCatalogSha256']))
            and raw == canonical(value), why)
    return value, utc(value['recordedAtUtc'], why)


def freeze(args):
    require(getattr(args, 'verified_idle_synthetic_baseline', False) is True, 'unverified_baseline')
    require(args.case.suffix == '.json' and not args.case.name.startswith('.'), 'invalid_case_output')
    with directory(args.case.parent) as folder:
        try:
            os.stat(args.case.name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused('case_exists')
        raw, hashes = inputs(args)
        baseline_time, old, new = validate_inputs(raw, hashes)
        issued = now_utc()
        recent(baseline_time, issued, 'baseline_not_recent')
        # The existing publisher fsyncs the private 0600 data and uses an
        # atomic same-directory hard link with no replacement, then dir fsync.
        preparation.publish(folder, args.case.name, canonical(record(issued, hashes, old, new)))
    return FROZEN


def reconcile(args):
    require(getattr(args, 'verified_fresh_same_idle_synthetic_source', False) is True, 'unverified_current_source')
    saved, issued = load_record(read(args.case, MAX_CASE))
    raw, hashes = inputs(args)
    require(hashes == saved['inputSha256'], 'frozen_input_bytes_changed')
    baseline_time, old, new = validate_inputs(raw, hashes)
    require(canonical(saved) == canonical(record(issued, hashes, old, new)), 'closed_case_binding_mismatch')
    recent(baseline_time, issued, 'baseline_not_recent_when_frozen')
    captured_time, current = capture(read(args.after, preparation.MAX_INVENTORY))
    require(captured_time > issued, 'after_not_later_than_case')
    recent(captured_time, now_utc(), 'after_not_recent')
    # Order differs if id or native insertion order differed. Compare the
    # entire code/title map, never just the counts or the proposed subset.
    require(current == old | new, 'current_catalog_does_not_match')
    return MATCH


def main(argv=None):
    parser = Parser(description=__doc__, prog='reconcile_edu_form_kind_import.py', allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    before = commands.add_parser('freeze', allow_abbrev=False, help='Зафиксировать входы до ручной отправки')
    after = commands.add_parser('reconcile', allow_abbrev=False, help='Только сверить текущие строки, без повтора')
    for sub in (before, after):
        for key in LIMITS:
            sub.add_argument('--' + key, required=True, type=Path)
        sub.add_argument('--case', type=Path, required=True)
    before.add_argument('--verified-idle-synthetic-baseline', action='store_true', required=True)
    after.add_argument('--after', type=Path, required=True)
    after.add_argument('--verified-fresh-same-idle-synthetic-source', action='store_true', required=True)
    args = parser.parse_args(argv)
    try:
        status = freeze(args) if args.command == 'freeze' else reconcile(args)
    except (Refused, preparation.Refused, xlsx.Invalid) as exc:
        print(PREFIX + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, OverflowError, RuntimeError):
        print(PREFIX + 'local_check_unavailable', file=sys.stderr)
        return 1
    print(json.dumps({'status': status}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
