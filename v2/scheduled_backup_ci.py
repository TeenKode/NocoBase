"""Proof of two real stock UTC scheduled ticks, on owned synthetic fixtures only."""
from datetime import datetime, timezone
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

import backup_attachment_ci as retained
import password_session_ci as strict

APP_PORT = 13005
TLS_PORT = 18445
BASE = 'https://127.0.0.1:18445'
MAX_JSON = 32 * 1024
MAX_ARCHIVE = 12 * 1024 * 1024
MAX_DUMP = 24 * 1024 * 1024
MAX_LOG = 2 * 1024 * 1024
PAYLOAD = b'Synthetic scheduled CF-02 attachment\x00\x01\xf0\n'
READY = b'main-pg17-native-file-attachments\n'
MANIFEST = '_metadata.json'
SETTINGS = ('scheduled', 'cron', 'keep', 'enableFilesBackup', 'storageId', 'encryptionPassword')
GETS = ('roles:check', 'backupSettings:get/1', 'backups:list', 'backups:taskStatus', 'backups:download')
POSTS = ('auth:signIn', 'attachments:create', 'backupSettings:update/1')
FILENAME = re.compile(r'[A-Za-z0-9_-]{1,180}\.txt', re.ASCII)
LOGO_NAME = re.compile(r'logo-[A-Za-z0-9_-]{1,32}\.png', re.ASCII)
LOGO_SIZE = 11_186
LOGO_SHA = '336df34155d0751dbc602e1dc54ca77f0ed1697340d0d6c5c8becfb2fd85228d'
BACKUP_NAME = re.compile(r'backup_([0-9]{8})_([0-9]{6})_[1-9][0-9]{3}\.nbdata', re.ASCII)
TICK_PREFIX = 'Next backup scheduled at '
LEAD = 13
MAX_DELAY = 80


def require(condition, error):
    if not condition:
        raise ValueError('Scheduled backup: ' + error)


def private_bytes(path, limit, *, growing=False):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and not before.st_mode & 0o077 and before.st_size <= limit,
                'unowned or oversized private fixture file')
        raw = stream.read(limit + 1)
        now = os.fstat(stream.fileno())
        require(len(raw) <= limit and (growing or now.st_size == len(raw) == before.st_size
                and now.st_mtime_ns == before.st_mtime_ns), 'private fixture file changed during verification')
        return raw


def read_policy(row, *, disabled=False):
    require(type(row) is dict and str(row.get('id')) == '1' and type(row['id']) in (int, str)
            and set(SETTINGS).issubset(row), 'missing exact singleton backup settings')
    policy = {key: row[key] for key in SETTINGS}
    require(type(policy['scheduled']) is bool and (not disabled or policy['scheduled'] is False)
            and type(policy['cron']) is str and 0 < len(policy['cron']) <= 80
            and type(policy['keep']) is int and 2 <= policy['keep'] <= 1000
            and policy['enableFilesBackup'] is True and policy['storageId'] is None
            and policy['encryptionPassword'] == '', 'not the fixed local files-enabled backup policy')
    return policy


class Wire:
    def __init__(self, opener):
        self.opener = opener

    def read(self, action, *, token=None, query=None, payload=None, mime='application/json',
             statuses=(200,), limit=MAX_JSON):
        require((action in GETS and payload is None or action in POSTS and type(payload) is bytes)
                and (query is None or action in ('backups:taskStatus', 'backups:download'))
                and (token is None or type(token) is str and re.fullmatch(r'[A-Za-z0-9_.-]{16,4000}', token)),
                'outside the closed stock route or auth scope')
        url = BASE + '/api/' + action + ('?' + urllib.parse.urlencode(query) if query else '')
        headers = {'Accept': 'application/json', 'X-Locale': 'en-US', 'X-Authenticator': 'basic',
                   'X-Data-Source': 'main', 'Accept-Encoding': 'identity'}
        if token:
            headers.update(Authorization='Bearer ' + token, **{'X-Role': 'root'})
        if payload is not None:
            headers['Content-Type'] = mime
        request = urllib.request.Request(url, data=payload, headers=headers)
        try:
            try:
                stream = self.opener.open(request, timeout=8)
            except urllib.error.HTTPError as error:
                stream = error
            with stream:
                require(stream.status in statuses and stream.geturl() == url
                        and 'Location' not in stream.headers and 'X-New-Token' not in stream.headers
                        and stream.headers.get('Content-Encoding', 'identity') == 'identity',
                        'unexpected stock HTTP response for ' + action)
                return stream.status, stream.headers, stream.read(limit + 1)
        except (OSError, http.client.HTTPException):
            raise ValueError('Scheduled backup: stock HTTPS request unavailable; no replay') from None

    def json(self, action, *, values=None, body=None, mime='application/json', **kwargs):
        require(values is None or body is None, 'ambiguous stock request body')
        if values is not None:
            body = json.dumps(values, ensure_ascii=True, allow_nan=False).encode('ascii')
        status, headers, raw = self.read(action, payload=body, mime=mime, **kwargs)
        if status == 204:
            require(not raw, 'unexpected empty response body')
            return None
        require(len(raw) <= MAX_JSON and headers.get_content_type() == 'application/json',
                'not a bounded stock JSON reply')
        decoded = strict.document(raw, MAX_JSON)
        require(type(decoded) is dict and 'data' in decoded and 'errors' not in decoded,
                'unexpected stock object envelope for ' + action)
        return decoded['data']

    def deny(self, action, query=None):
        _, headers, raw = self.read(action, statuses=(401, 403), query=query)
        doc = strict.document(raw, MAX_JSON)
        require(headers.get_content_type() == 'application/json' and type(doc) is dict
                and set(doc) == {'errors'} and type(doc['errors']) is list and bool(doc['errors']),
                'not a native authorization denial')

    def download(self, name, token):
        require(BACKUP_NAME.fullmatch(name), 'invalid download selection')
        _, headers, raw = self.read('backups:download', token=token, query={'filterByTk': name}, limit=MAX_ARCHIVE)
        require(0 < len(raw) <= MAX_ARCHIVE and headers.get_filename() == name,
                'unexpected exact archive download')
        return raw


def upload(wire, token):
    boundary = 'cf02-scheduled-synthetic-fixture-only'
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
            'filename="scheduled-synthetic.txt"\r\nContent-Type: text/plain\r\n\r\n').encode('ascii')
    body += PAYLOAD + f'\r\n--{boundary}--\r\n'.encode('ascii')
    row = wire.json('attachments:create', token=token, body=body, statuses=(200, 201),
                    mime='multipart/form-data; boundary=' + boundary)
    require(type(row) is dict and type(row.get('filename')) is str and FILENAME.fullmatch(row['filename'])
            and row.get('path') in ('', None) and type(row.get('size')) is int and row['size'] == len(PAYLOAD),
            'unexpected stock uploaded attachment')
    return row


def cron_at(epoch):
    utc = datetime.fromtimestamp(epoch, timezone.utc)
    return f'{utc.second} {utc.minute} {utc.hour} {utc.day} {utc.month} *'


def expected_log(epoch):
    utc = datetime.fromtimestamp(epoch, timezone.utc)
    return TICK_PREFIX + utc.strftime('%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)')


def timer_markers(path):
    raw = private_bytes(path, MAX_LOG, growing=True)
    schedule = []
    for line in raw.split(b'\n')[:-1]:
        if TICK_PREFIX.encode('ascii') not in line:
            continue  # Do not expose or parse unrelated stock log records.
        event = strict.document(line, 4096)
        require(type(event) is dict and event.get('app') == 'main' and event.get('module') == 'backups'
                and event.get('level') == 'info' and type(event.get('message')) is str
                and event['message'].startswith(TICK_PREFIX), 'unexpected native timer witness')
        schedule.append(event['message'])
    return schedule


def due(clock, stamp, elapsed):
    # Bound scheduling by both wall (stock cron) and monotonic time; do not
    # allow a jumped clock to be mistaken for a future scheduled event.
    wall, mono = time.time(), time.monotonic()
    require(abs((wall - stamp) - (mono - elapsed)) < 1.0, 'clock changed during timer observation')
    return wall >= clock


def output_state(archive_dir, stage_dir, epoch, *, early=False):
    archive_names = {entry.name for entry in archive_dir.iterdir()}
    stage_names = {entry.name for entry in stage_dir.iterdir()}
    if early:
        require(not archive_names and not stage_names, 'backup output or lock appeared before the scheduled window')
        return None
    for name in stage_names:
        base = name if not name.endswith('.nbdata.lock') else name.removesuffix('.nbdata.lock')
        require(BACKUP_NAME.fullmatch(base + '.nbdata'), 'unexpected private backup staging entry')
    actual = [name for name in archive_names if BACKUP_NAME.fullmatch(name)]
    require(len(actual) <= 1, 'more than one new stock archive')
    if not actual:
        require(not archive_names, 'unrelated private backup outputs')
        return None
    name = actual[0]
    base = name.removesuffix('.nbdata')
    sidecar = base + MANIFEST
    require(archive_names.issubset({name, sidecar}) and stage_names.issubset({base, name + '.lock'}),
            'unexpected concurrent backup output or work')
    if stage_names or archive_names != {name, sidecar}:
        return None
    matched = BACKUP_NAME.fullmatch(name)
    named_time = datetime.strptime(''.join(matched.groups()), '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)
    require(epoch <= named_time.timestamp() < epoch + MAX_DELAY
            and (archive_dir / name).stat().st_mtime >= epoch
            and (archive_dir / sidecar).stat().st_mtime >= epoch, 'stock archive not from the observed tick window')
    return name


def stable_tick(wire, token, archive_dir, stage_dir, log, original, read_settings):
    # The stock list may remove stale locks. Observe empty physical staging
    # before any authorized list request as well as before arming.
    output_state(archive_dir, stage_dir, 0, early=True)
    require(timer_markers(log) == [] and wire.json('backups:list', token=token) == [],
            'not a fresh disabled native scheduler')
    stamp, elapsed = time.time(), time.monotonic()
    epoch = int(stamp) + LEAD
    cron = cron_at(epoch)
    armed = dict(original, scheduled=True, cron=cron)
    output_state(archive_dir, stage_dir, epoch, early=True)
    try:
        wire.json('backupSettings:update/1', token=token, values={'scheduled': True, 'cron': cron},
                  statuses=(200, 204))
        require(read_settings() == armed and time.time() < epoch - 2, 'future schedule was not securely armed')
        while not due(epoch - 2, stamp, elapsed):
            output_state(archive_dir, stage_dir, epoch, early=True)
            markers = timer_markers(log)
            if markers:
                require(markers == [expected_log(epoch)], 'different or duplicate stock scheduled instant')
            time.sleep(.1)
        observed = timer_markers(log)
        require(observed == [expected_log(epoch)] and not due(epoch, stamp, elapsed),
                'no exact native schedule witness while the instant was still in the future')
        # Guard the last unambiguous pre-window time as well, without assuming
        # an arbitrarily preemptible user-space poll runs on the exact second.
        while not due(epoch - .3, stamp, elapsed):
            output_state(archive_dir, stage_dir, epoch, early=True)
            time.sleep(.08)
        while not due(epoch, stamp, elapsed):
            time.sleep(.05)
        while not due(epoch + MAX_DELAY, stamp, elapsed):
            name = output_state(archive_dir, stage_dir, epoch)
            if name:
                status = wire.json('backups:taskStatus', token=token, query={'names[]': name})
                if status == {name: {'inProgress': True}} or status == {}:
                    time.sleep(.2)  # Cache completion can lag the asynchronous lock/sidecar.
                    continue
                inventory = wire.json('backups:list', token=token)
                require(type(inventory) is list and len(inventory) == 1
                        and type(inventory[0]) is dict and inventory[0].get('name') == name
                        and inventory[0].get('inProgress') is False and status == {name: {'inProgress': False}},
                        'one actual stock completed candidate was not observed')
                break
            time.sleep(.2)
        else:
            raise ValueError('Scheduled backup: no durable archive and empty scratch after the real tick')
    finally:
        wire.json('backupSettings:update/1', token=token, values={k: original[k] for k in ('scheduled', 'cron')},
                  statuses=(200, 204))
        require(read_settings() == original,
                'original native backup settings not restored')
    require(timer_markers(log) == [expected_log(epoch)] and output_state(archive_dir, stage_dir, epoch) == name,
            'another stock job or duplicate timer was observed')
    return epoch, name, armed


class MissingFixtureAttachment(ValueError):
    """Expected semantic refusal in the separate missing-file lane only."""


def archive_data(raw, sidecar, retained_name, logo_name, selected_name, *, prove_missing=False):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_ARCHIVE and FILENAME.fullmatch(retained_name)
            and FILENAME.fullmatch(selected_name) and retained_name != selected_name
            and LOGO_NAME.fullmatch(logo_name), 'invalid bounded archive selection')
    keep, logo, selected = ('uploads/' + n for n in (retained_name, logo_name, selected_name))
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            listed = archive.infolist()
            names = [entry.filename for entry in listed]
            required = {MANIFEST, 'data', keep, logo}
            require(len(names) == len(set(names)) and required <= set(names) <= required | {selected}
                    and not archive.comment and sum(x.file_size for x in listed) <= MAX_DUMP + MAX_JSON
                    and all(not e.is_dir() and not e.flag_bits & 1 and not e.comment
                            and stat.S_IFMT(e.external_attr >> 16) in (0, stat.S_IFREG)
                            and e.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for e in listed),
                    'unexpected archive inventory, structure or bounds')
            require(archive.getinfo(MANIFEST).file_size <= MAX_JSON
                    and 5 < archive.getinfo('data').file_size <= MAX_DUMP,
                    'oversized metadata or missing PostgreSQL member')
            metadata = archive.read(MANIFEST)
            meta = strict.document(metadata, MAX_JSON)
            require(metadata == sidecar and type(meta) is dict and meta.get('version') == '2.2.53'
                    and type(meta.get('metadataVersion')) is int and meta['metadataVersion'] == 2
                    and meta.get('enableFilesBackup') is True
                    and type(meta.get('database')) is dict and meta['database'].get('dialect') == 'postgres'
                    and meta['database'].get('toolchain') == 'postgres', 'unexpected exact native archive metadata')
            require(archive.getinfo(keep).file_size == len(retained.PAYLOAD)
                    and hashlib.sha256(archive.read(keep)).digest() == hashlib.sha256(retained.PAYLOAD).digest(),
                    'retained archive member differs')
            require(archive.getinfo(logo).file_size == LOGO_SIZE
                    and hashlib.sha256(archive.read(logo)).hexdigest() == LOGO_SHA, 'bundled public logo differs')
            missing = selected not in names
            if not missing:
                require(archive.getinfo(selected).file_size == len(PAYLOAD)
                        and hashlib.sha256(archive.read(selected)).digest() == hashlib.sha256(PAYLOAD).digest(),
                        'selected archive attachment differs')
            # All admitted members are fully read (verifying ZIP CRC). No
            # generic extraction or reading/copying an application AES key.
            with archive.open('data') as handle:
                dump = handle.read(MAX_DUMP + 1)
            require(5 < len(dump) <= MAX_DUMP and dump.startswith(b'PGDMP'), 'not a bounded stock PostgreSQL dump')
    except (OSError, RuntimeError, EOFError, zipfile.BadZipFile, NotImplementedError):
        raise ValueError('Scheduled backup: invalid native ZIP or CRC') from None
    if prove_missing:
        require(missing, 'negative archive unexpectedly includes the deliberately missing attachment')
    elif missing:
        raise MissingFixtureAttachment('Scheduled backup: required native attachment absent')
    return dump
