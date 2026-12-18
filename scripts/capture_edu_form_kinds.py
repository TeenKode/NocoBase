"""Снять малую опись форм обучения на проверенном синтетическом стенде."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import sys
import urllib.parse

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import prepare_edu_form_kinds as preparation


HOST, PORT = '127.0.0.1', 18443
SOURCE = 'main'
FIELDS = ('id', 'code', 'title')
MAX_ROWS = 24
PAGE_SIZE = MAX_ROWS + 1
MAX_BODY, MAX_CA, MAX_TOKEN = 128 * 1024, 16 * 1024, 4096
SESSION_SECONDS, SOCKET_SECONDS = 15, 5
ROLE = '/api/roles:check'
LIST = '/api/' + preparation.COLLECTION + ':list?' + urllib.parse.urlencode(
    (('page', '1'), ('pageSize', str(PAGE_SIZE)), ('sort', 'id'),
     *(('fields[]', field) for field in FIELDS)))
PREFIX = 'EDU form-kind capture refused: '
JWS = re.compile(rb'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
INT8 = re.compile(r'[1-9][0-9]{0,18}')
SHA256 = re.compile(r'[0-9a-f]{64}')
MEDIA = re.compile(r'application/json; charset=utf-8', re.IGNORECASE | re.ASCII)
UNEXPECTED_HEADERS = ('Location', 'Content-Location', 'Content-Disposition', 'Set-Cookie',
                      'X-New-Token', 'WWW-Authenticate', 'Content-Range', 'Link', 'Refresh')


class Refused(ValueError):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, PREFIX + 'invalid_arguments\n')


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def expected_count(raw):
    if not re.fullmatch(r'[1-9][0-9]?', raw) or not 1 <= int(raw) <= MAX_ROWS:
        raise argparse.ArgumentTypeError('expected tiny count')
    return int(raw)


def server_pin(raw):
    if not SHA256.fullmatch(raw):
        raise argparse.ArgumentTypeError('expected SHA-256')
    return raw


@contextmanager
def private_directory(path, reason):
    try:
        absolute = path.absolute()
        require(absolute == path.resolve(strict=True), reason)
        fd = os.open(absolute, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, RuntimeError):
        raise Refused(reason) from None
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, reason)
        yield fd
    finally:
        os.close(fd)


def read_token(path):
    # Never prompt with terminal echo, take a token from argv/environment,
    # follow a link, or read a pipe/device. Exactly one bounded JWS line.
    reason = 'private_root_token_required'
    require(path.name and path.name not in ('.', '..'), reason)
    try:
        with private_directory(path.parent, reason) as directory:
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
            with os.fdopen(os.open(path.name, flags, dir_fd=directory), 'rb') as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                        and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= MAX_TOKEN, reason)
                data = stream.read(MAX_TOKEN + 1)
                require(len(data) == info.st_size and
                        preparation.version_of(os.fstat(stream.fileno())) == preparation.version_of(info), reason)
    except OSError:
        raise Refused(reason) from None
    value = data.removesuffix(b'\n')
    require(JWS.fullmatch(value), reason)
    return value.decode('ascii')


def trusted_context(path):
    reason = 'explicit_trusted_ca_required'
    try:
        require(path.absolute() == path.resolve(strict=True), reason)
        pem = preparation.bounded_read(path, MAX_CA, 'ca').decode('ascii')
        require(re.fullmatch(r'-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+'
                             r'-----END CERTIFICATE-----\r?\n?', pem), reason)
        # Do not merge the OS CA store or honor ambient SSLKEYLOGFILE.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        require(context.cert_store_stats() == {'x509': 0, 'crl': 0, 'x509_ca': 0}
                and context.keylog_filename is None and context.check_hostname
                and context.verify_mode == ssl.CERT_REQUIRED, reason)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cadata=pem)
        loaded = context.cert_store_stats()
        require(loaded['x509'] == 1 and loaded['crl'] == 0, reason)
        return context
    except (OSError, ValueError, RuntimeError):
        raise Refused(reason) from None


@contextmanager
def total_deadline():
    # A short socket timeout by itself does not stop a trickling peer.
    # The command is a single POSIX process; the deadline ends before any
    # local publication, and only the network phase can receive this signal.
    def expired(_signal, _frame):
        raise Refused('native_deadline_exceeded')
    try:
        require(signal.getitimer(signal.ITIMER_REAL) == (0, 0), 'native_deadline_unavailable')
        previous = signal.signal(signal.SIGALRM, expired)
    except (AttributeError, OSError, ValueError):
        raise Refused('native_deadline_unavailable') from None
    try:
        signal.setitimer(signal.ITIMER_REAL, SESSION_SECONDS)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def document(raw):
    def unique(entries):
        pairs = dict(entries)
        if len(pairs) != len(entries):
            raise ValueError('duplicate JSON key')
        return pairs

    def bad_constant(_):
        raise ValueError('non-JSON constant')

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        raise Refused('native_json_invalid') from None


def native_page(value, expected):
    require(type(value) is dict and value.keys() == {'data', 'meta'}, 'catalog_page_incomplete')
    rows, meta = value['data'], value['meta']
    require(type(rows) is list and type(meta) is dict
            and meta.keys() == {'page', 'pageSize', 'count', 'totalPage'}
            and all(type(item) is int for item in meta.values())
            and meta['page'] == 1 and meta['pageSize'] == PAGE_SIZE and meta['totalPage'] == 1
            and 1 <= expected == meta['count'] == len(rows) <= MAX_ROWS, 'catalog_page_incomplete')
    report, codes, previous = [], set(), (0, '')
    for row in rows:
        require(type(row) is dict and row.keys() == set(FIELDS), 'catalog_row_invalid')
        identity = row['id']
        # Stock PG keeps big positive int8 IDs as decimal strings, but emits
        # safe small positives as JSON numbers. Never accept a wire number
        # that a JS server could have rounded; retain both exact wire types.
        if type(identity) is int and 1 <= identity <= 2**53 - 1:
            digits = str(identity)
        else:
            require(type(identity) is str and INT8.fullmatch(identity), 'catalog_row_identity_invalid')
            digits = identity
        numeric_order = len(digits), digits
        require(previous < numeric_order <= (19, '9223372036854775807'), 'catalog_row_identity_invalid')
        previous = numeric_order
        try:
            code, title = preparation.literal(row['code']), preparation.literal(row['title'])
        except preparation.Refused:
            raise Refused('catalog_row_not_literal') from None
        require(code not in codes, 'catalog_duplicate_code')
        codes.add(code)
        report.append((identity, code, title))
    return tuple(report)


def require_root(value):
    require(type(value) is dict and value.keys() == {'data', 'meta'}
            and type(value['data']) is dict and type(value['meta']) is dict
            and value['meta'].keys() == {'dataSources'} and type(value['meta']['dataSources']) is dict
            and value['meta']['dataSources'].keys() <= {SOURCE}
            and value['data'].get('role') == 'root' and value['data'].get('allowAll') is True
            and value['data'].get('roleMode') == 'default', 'native_root_required')


class ReadSession:
    def __init__(self, connection, peer, token):
        self.connection, self.peer = connection, peer
        self.headers = {'Authorization': 'Bearer ' + token, 'X-Role': 'root', 'X-Data-Source': SOURCE,
                        # Stock auth 2.2.53 refuses renewal on this exact
                        # Accept value. The fixed object actions still send JSON.
                        'X-Authenticator': 'basic', 'Accept': 'text/event-stream',
                        'Accept-Encoding': 'identity', 'Cache-Control': 'no-store, no-cache'}
        self.steps = iter((ROLE, LIST, LIST, ROLE))

    def get(self, path):
        require(path == next(self.steps, None) and self.connection.sock is self.peer,
                'native_connection_changed')
        self.connection.request('GET', path, headers=self.headers)
        with self.connection.getresponse() as response:
            if response.status in (401, 403):
                raise Refused('native_root_required')
            require(response.status == 200 and response.version == 11, 'native_unexpected_status')
            content = response.headers.get_all('Content-Type', [])
            sizes = response.headers.get_all('Content-Length', [])
            require(len(content) == len(sizes) == 1 and MEDIA.fullmatch(content[0])
                    and not any(header in response.headers for header in
                                (*UNEXPECTED_HEADERS, 'Content-Encoding', 'Transfer-Encoding')),
                    'native_unexpected_headers')
            require(re.fullmatch(r'[1-9][0-9]{0,5}', sizes[0]) and int(sizes[0]) <= MAX_BODY,
                    'native_response_limit')
            size = int(sizes[0])
            raw = response.read(size)
            require(len(raw) == size, 'native_response_incomplete')
        require(self.connection.sock is self.peer, 'native_connection_changed')
        return document(raw)


def capture(context, expected_pin, token, expected):
    # Connect exactly once. No URL input, proxy discovery, redirects, cookies,
    # auth renewals, replay or implicit fallback transport.
    connection = http.client.HTTPSConnection(HOST, PORT, context=context, timeout=SOCKET_SECONDS)
    connection.auto_open = 0
    try:
        with total_deadline():
            connection.connect()
            peer = connection.sock
            require(peer is not None and peer.getpeername() == (HOST, PORT)
                    and hashlib.sha256(peer.getpeercert(binary_form=True)).hexdigest() == expected_pin,
                    'native_tls_peer_mismatch')
            session = ReadSession(connection, peer, token)
            require_root(session.get(ROLE))
            first = native_page(session.get(LIST), expected)
            second = native_page(session.get(LIST), expected)
            require(first == second, 'catalog_changed_between_reads')
            require_root(session.get(ROLE))
    except (ssl.SSLError, OSError, http.client.HTTPException):
        raise Refused('native_transport_unavailable') from None
    finally:
        connection.close()
    return first


def inventory(rows):
    result = {
        'format': preparation.FORMAT, 'collection': preparation.COLLECTION, 'dataSource': SOURCE,
        'capturedAtUtc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'complete': True, 'totalCount': len(rows),
        'rows': [{'code': code, 'title': title} for _, code, title in rows],
    }
    raw = (json.dumps(result, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
           .encode('utf-8') + b'\n')
    require(preparation.inventory_codes(raw) == {row[1] for row in rows}, 'local_inventory_incompatible')
    return raw


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--verified-tiny-synthetic-stand', action='store_true', required=True)
    parser.add_argument('--expected-count', type=expected_count, required=True)
    parser.add_argument('--ca-file', type=Path, required=True)
    parser.add_argument('--server-cert-sha256', type=server_pin, required=True)
    parser.add_argument('--root-token-file', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        name = args.output.name
        require(args.output.suffix == '.json' and not name.startswith('.'), 'invalid_json_output')
        with private_directory(args.output.parent, 'private_output_directory_required') as directory:
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Refused('output_exists')
            context, token = trusted_context(args.ca_file), read_token(args.root_token_file)
            rows = capture(context, args.server_cert_sha256, token, args.expected_count)
            raw = inventory(rows)
            preparation.publish(directory, name, raw)
    except (Refused, preparation.Refused) as exc:
        print(PREFIX + str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError):
        print(PREFIX + 'local_io_failed', file=sys.stderr)
        return 1
    print(json.dumps({'capturedRows': len(rows), 'inventorySha256': hashlib.sha256(raw).hexdigest()}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
