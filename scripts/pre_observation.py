"""Capture or replay a private internal PRE aggregate receipt, not source evidence."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import pre_enrollment_as_of as pre


FORMAT = 'internal-pre-aggregate-receipt-v1'
MAX_RECEIPT = 8192
SHA256 = re.compile(r'[0-9a-f]{64}')
UTC = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
CONTEXT = {'scopeId': pre.exact_id, 'academicYearId': pre.exact_id, 'observedOn': pre.calendar_date}


class Refused(ValueError):
    pass


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default message can echo caller-supplied paths or values.
        self.print_usage(sys.stderr)
        self.exit(2, 'PRE observation unavailable: invalid_arguments\n')


def coordinates(args):
    return {'scopeId': args.scope_id, 'academicYearId': args.year_id, 'observedOn': args.observed_on}


def checked_receipt(raw):
    def fields(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate key')
            result[key] = value
        return result

    def invalid_number(_):
        raise ValueError('invalid number')

    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=fields, parse_constant=invalid_number)
        if (not isinstance(doc, dict)
                or doc.keys() != {'format', 'basis', 'capturedAtUtc', 'publicQuerySha256', 'observation'}
                or doc['format'] != FORMAT or doc['basis'] != pre.BASIS):
            raise ValueError('schema')
        stamp, digest, observed = doc['capturedAtUtc'], doc['publicQuerySha256'], doc['observation']
        if (not isinstance(stamp, str) or not UTC.fullmatch(stamp)
                or not isinstance(digest, str) or not SHA256.fullmatch(digest)
                or not isinstance(observed, dict) or observed.keys() != set(CONTEXT) | pre.METRICS):
            raise ValueError('metadata')
        datetime.fromisoformat(stamp[:-1] + '+00:00')
        for name, validate in CONTEXT.items():
            if not isinstance(observed[name], str):
                raise ValueError('coordinate')
            validate(observed[name])
        pre.validated_metrics({key: observed[key] for key in pre.METRICS})
        return doc
    except (ValueError, UnicodeError, RecursionError, argparse.ArgumentTypeError):
        raise Refused('invalid_receipt') from None


@contextmanager
def private_directory(path):
    if not path.name or path.name in ('.', '..'):
        raise Refused('invalid_receipt_path')
    try:
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise Refused('private_receipt_directory_required') from None
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise Refused('private_receipt_directory_required')
        yield fd, path.name
    finally:
        os.close(fd)


def require_new(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise Refused('receipt_exists')


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_receipt(directory, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        with os.fdopen(os.open(name, flags, dir_fd=directory), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise Refused('private_regular_receipt_required')
            if not 0 < info.st_size <= MAX_RECEIPT:
                raise Refused('invalid_receipt')
            data = stream.read(MAX_RECEIPT + 1)
            if len(data) != info.st_size or metadata(os.fstat(stream.fileno())) != metadata(info):
                raise Refused('receipt_changed_during_read')
    except OSError:
        raise Refused('receipt_read_failed') from None
    return checked_receipt(data)


def publish(directory, name, doc):
    data = (json.dumps(doc, sort_keys=True, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')
    if len(data) > MAX_RECEIPT:
        raise Refused('invalid_receipt')
    stage = '.pre-observation-' + secrets.token_hex(16)
    if stage == name:
        stage += '.part'
    staged = published = False
    try:
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=directory)
        staged = True
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(stage, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        except FileExistsError:
            raise Refused('receipt_exists') from None
        published = True
        os.unlink(stage, dir_fd=directory)
        staged = False
        os.fsync(directory)
    except OSError:
        raise Refused('receipt_published_durability_uncertain' if published else 'receipt_write_failed') from None
    finally:
        if staged:
            try:
                os.unlink(stage, dir_fd=directory)
            except OSError:
                pass  # Never unlink the published name or a contender.


def capture(args, directory, name):
    require_new(directory, name)
    metrics, query = pre.evaluate(args)
    doc = {'format': FORMAT, 'basis': pre.BASIS,
           'capturedAtUtc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
           'publicQuerySha256': query, 'observation': {**coordinates(args), **metrics}}
    publish(directory, name, doc)
    return 'receipt_created'


def replay(args, directory, name):
    """Return the recomputed metrics after checking the same once-loaded receipt."""
    doc = read_receipt(directory, name)
    observed = doc['observation']
    if any(observed[key] != value for key, value in coordinates(args).items()):
        raise Refused('observation_context_mismatch')
    actual, _ = pre.evaluate(args, expected_query_sha256=doc['publicQuerySha256'])
    if actual != {key: observed[key] for key in pre.METRICS}:
        raise Refused('aggregate_mismatch')
    return actual


def verify(args, directory, name):
    replay(args, directory, name)
    return 'aggregate_match'


def main(argv=None):
    parser = PrivateParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('capture', 'verify'):
        params = commands.add_parser(command)
        params.add_argument('--receipt', required=True, type=Path,
                            help='a file in an existing caller-owned directory with mode 0700')
        pre.add_snapshot_arguments(params)
    args = parser.parse_args(argv)
    try:
        with private_directory(args.receipt) as (directory, name):
            status = (capture if args.command == 'capture' else verify)(args, directory, name)
    except (Refused, pre.Refused) as exc:
        print(f'PRE observation unavailable: {exc}', file=sys.stderr)
        return 1
    except OSError:
        print('PRE observation unavailable: receipt_file_error', file=sys.stderr)
        return 1
    print(json.dumps({'status': status, 'sourceIdentityVerified': False}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
