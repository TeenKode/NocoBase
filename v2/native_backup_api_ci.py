"""CF-02 synthetic Backup Manager online API evidence; never a restore utility."""
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import PurePosixPath

from native_backup_lab_ci import PORTS, Refused
import re
import secrets
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile


ROOT_ROLE = 'root'
READER = 'ciCf02ScopedReader'
PUBLISHED = 'CI CF-02 published site'
PRIVATE = 'CI CF-02 scoped-out site'
PERSON = 'CI CF-02 protected person'
ORG = 'CI CF-02 protected organization'
DECOY = 'CI CF-02 replacement target'
FILE_BODY = b'CF-02 synthetic native online backup\x00\x01\xff\n'
FILE = re.compile(r'[a-zA-Z0-9_-]{1,180}\.txt')
BACKUP = re.compile(r'[a-zA-Z0-9_.-]{1,160}\.nbdata')
DENIED = (401, 403)
# The pinned native view path appends this audit metadata even when the
# configured data field projection is only id/title.
SITE_READER_FIELDS = {'id', 'title', 'createdAt', 'updatedAt', 'createdById'}
MAX_ARCHIVE = 24 * 1024 * 1024
API_ROOTS = {'auth', 'roles', 'users', 'collections', 'schoolSites', 'schoolPeople', 'schoolOrganizations',
             'dataSources', 'departments', 'attachments', 'backup', 'backups'}
MAX_JSON = 1024 * 1024


def decode(raw):
    def pairs(entries):
        out = {}
        for key, value in entries:
            if key in out:
                raise Refused('Duplicate native fixture JSON field')
            out[key] = value
        return out

    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NativeApi:
    def __init__(self, stage):
        if stage not in PORTS:
            raise Refused('Unexpected online backup fixture endpoint')
        self.stage = stage
        self.origin = f'http://127.0.0.1:{PORTS[stage][0]}'
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def send(self, path, *, query=None, session=None, payload=None, content=None, limit=MAX_JSON, timeout=20):
        if not re.fullmatch(r'/(?:api/[a-zA-Z0-9_:/-]+|storage/uploads/[a-zA-Z0-9_-]{1,180}\.txt)', path):
            raise Refused('Unexpected native fixture request path')
        if path.startswith('/api/') and re.split(r'[:/]', path[5:], 1)[0] not in API_ROOTS:
            raise Refused('Native API not in the approved synthetic rehearsal')
        params = '?' + urllib.parse.urlencode(query) if query else ''
        headers = {'Accept': 'application/json', 'X-Authenticator': 'basic'}
        if session:
            headers.update({'Authorization': 'Bearer ' + session[0], 'X-Role': session[1]})
        if payload is not None:
            headers['Content-Type'] = content or 'application/json'
        request = urllib.request.Request(self.origin + path + params, data=payload, headers=headers)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                status, raw = response.status, response.read(limit + 1)
        except urllib.error.HTTPError as error:
            with error:
                status, raw = error.code, error.read(limit + 1)
        if len(raw) > limit:
            raise Refused('Oversized native fixture response')
        return status, raw

    def action(self, resource, *, session=None, query=None, values=None, expected=(200,), with_status=False):
        data = json.dumps(values).encode('utf-8') if values is not None else None
        status, raw = self.send('/api/' + resource, query=query, session=session, payload=data)
        if status not in expected:
            raise Refused(f'Unexpected native fixture action HTTP {status}')
        try:
            packet = decode(raw) if raw and status < 400 else None
        except (UnicodeError, ValueError):
            raise Refused('Invalid native fixture JSON') from None
        result = packet.get('data') if isinstance(packet, dict) else packet
        return (status, result) if with_status else result

    def login(self, credentials, role, *, should_work=True):
        result = self.action('auth:signIn', values={'account': credentials[0], 'password': credentials[1]},
                             expected=(200,) if should_work else DENIED)
        if not should_work:
            return None
        token = result.get('token') if isinstance(result, dict) else None
        if not isinstance(token, str) or not token or len(token) > 8192 or not token.isascii():
            raise Refused('Missing authenticated synthetic fixture session')
        session = (token, role)
        effective = self.action('roles:check', session=session)
        if not isinstance(effective, dict) or effective.get('role') != role or effective.get('allowAll') is not (role == ROOT_ROLE):
            raise Refused('Unexpected effective native fixture role')
        return session

    def multipart(self, resource, filename, data, *, session=None):
        if resource not in ('attachments:create', 'backups:upload'):
            raise Refused('Unexpected native fixture multipart action')
        if not re.fullmatch(r'cf02-(?:fixture\.txt|synthetic\.nbdata)', filename):
            raise Refused('Unexpected synthetic multipart name')
        boundary = 'cf02-' + secrets.token_hex(24)
        mime = 'text/plain' if resource == 'attachments:create' else 'application/octet-stream'
        head = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
                f'filename="{filename}"\r\nContent-Type: {mime}\r\n\r\n').encode('ascii')
        password = (f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="password"\r\n\r\n'
                    .encode('ascii') if resource == 'backups:upload' else b'')
        return self.send('/api/' + resource, session=session,
                         payload=head + data + password + f'\r\n--{boundary}--\r\n'.encode('ascii'),
                         content='multipart/form-data; boundary=' + boundary, timeout=40)

    def upload_archive(self, blob, session, *, admit, expected=(200, 201)):
        # A caller-pinned runtime admission is required *each* time, including
        # denial checks. No arbitrary origin, DB, archive path, or restore flags.
        role = session[1] if session else None
        if not ((self.stage == 'restore' and role == ROOT_ROLE and expected == (200, 201))
                or (self.stage == 'refusal' and role in (None, READER) and expected == DENIED)):
            raise Refused('Native upload is outside the exact fixture stage and role')
        if not isinstance(blob, Archive):
            raise Refused('Unverified native fixture archive')
        blob.verify_seal()
        admit(self.stage, blob, role)
        status, raw = self.multipart('backups:upload', 'cf02-synthetic.nbdata', blob.payload, session=session)
        if status not in expected:
            raise Refused('Unexpected native restore upload HTTP ' + str(status))
        if status >= 400:
            return None
        try:
            body = decode(raw)['data']
            task = body['task']
            if body.get('status') != 'ok' or str(uuid.UUID(task, version=4)) != task:
                raise Refused('Invalid native restore task UUID')
        except (KeyError, TypeError, UnicodeError, ValueError, AttributeError):
            raise Refused('Missing native restore acknowledgment; do not repeat') from None
        return task


def record_id(row):
    if not isinstance(row, dict):
        raise Refused('Missing native fixture record')
    value = row.get('id')
    if type(value) not in (str, int) or not re.fullmatch(r'[1-9][0-9]{0,18}', str(value)):
        raise Refused('Invalid native fixture record ID')
    return str(value)


@dataclass(frozen=True)
class Archive:
    payload: bytes
    sha256: str
    filename: str
    data: bytes
    plugins: frozenset[str]
    aes: bytes | None

    def verify_seal(self):
        if not self.payload or len(self.payload) > MAX_ARCHIVE or hashlib.sha256(self.payload).hexdigest() != self.sha256:
            raise Refused('Synthetic archive changed or exceeded the fixture limit')


def native_archive(payload, name, expected_files, aes):
    if not isinstance(payload, bytes) or not 0 < len(payload) <= MAX_ARCHIVE or not FILE.fullmatch(name):
        raise Refused('Invalid synthetic native archive or filename')
    if (not isinstance(expected_files, dict) or not 1 <= len(expected_files) <= 2
            or expected_files.get(name) != hashlib.sha256(FILE_BODY).hexdigest()
            or any(not re.fullmatch(r'[a-zA-Z0-9_-]{1,180}\.(?:txt|png)', key)
                   or not re.fullmatch(r'[a-f0-9]{64}', value)
                   or (key != name and not key.endswith('.png')) for key, value in expected_files.items())):
        raise Refused('Source attachment fixture inventory is not admitted')
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as opened:
            names = set()
            total = 0
            for member in opened.infolist():
                path = member.filename
                pp = PurePosixPath(path)
                mode = stat.S_IFMT(member.external_attr >> 16)
                if (path != member.orig_filename or path in names or pp.is_absolute() or '\\' in path or '..' in pp.parts
                        or str(pp) != path.rstrip('/') or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
                        or (mode == stat.S_IFDIR and not member.is_dir()) or member.flag_bits & 1):
                    raise Refused('Unexpected native fixture ZIP shape')
                names.add(path)
                total += member.file_size
                if total > 2 * MAX_ARCHIVE:
                    raise Refused('Native fixture archive exceeds expansion limit')
            required = {'data', '_metadata.json', *('uploads/' + filename for filename in expected_files)}
            if aes is not None:
                if not 0 < len(aes) <= 4096:
                    raise Refused('Unexpected synthetic archive key length')
                required.add('aes_key.dat')
            if not required <= names or names - required - {'uploads/'} or opened.testzip() is not None:
                raise Refused('Unexpected native fixture ZIP inventory or CRC')
            info = opened.getinfo('_metadata.json')
            if info.file_size > 16 * 1024:
                raise Refused('Oversized native fixture archive metadata')
            meta = decode(opened.read(info))
            db = meta.get('database', {})
            if (meta.get('metadataVersion') != 2 or meta.get('version') != '2.2.53'
                    or meta.get('enableFilesBackup') is not True or db.get('dialect') != 'postgres'
                    or db.get('toolchain') != 'postgres' or db.get('underscored') not in (None, False)
                    or db.get('tablePrefix') not in (None, '') or db.get('schema') not in (None, 'public')
                    or not re.match(r'^(?:PostgreSQL )?17(?:\.|$)', str(db.get('version')))
                    or not re.search(r'\b17\.', str(db.get('backupClientVersion')))):
                raise Refused('Unexpected native fixture archive contract')
            entries = meta.get('plugins')
            if (not isinstance(entries, list) or not entries or len(entries) > 150
                    or any(not isinstance(item, dict) or not isinstance(item.get('packageName'), str)
                           or not re.fullmatch(r'@nocobase/(?:plugin-)?[a-z0-9-]+', item['packageName'])
                           for item in entries)):
                raise Refused('Unexpected native fixture archive plugin inventory')
            packages = frozenset(item['packageName'] for item in entries)
            if len(packages) != len(entries):
                raise Refused('Duplicate archived native plugin')
            if aes is not None and opened.read('aes_key.dat') != aes:
                raise Refused('Native archive key does not match its fixture source')
            data = opened.read('data')
            if (not data.startswith(b'PGDMP') or opened.read('uploads/' + name) != FILE_BODY
                    or any(hashlib.sha256(opened.read('uploads/' + filename)).hexdigest() != wanted
                           for filename, wanted in expected_files.items())):
                raise Refused('Native backup omitted expected dump or synthetic attachment')
    except (zipfile.BadZipFile, KeyError, AttributeError, UnicodeError, ValueError):
        raise Refused('Malformed synthetic native archive evidence') from None
    return Archive(payload, hashlib.sha256(payload).hexdigest(), name, data, packages, aes)


def capture(api, session, filename, source_uploads, aes, *, seconds=90):
    if api.stage != 'source':
        raise Refused('Only the independent native source may generate the test archive')
    created = api.action('backup:create', session=session, values={}, expected=(200, 201))
    name = created.get('name') if isinstance(created, dict) else None
    if not isinstance(name, str) or not BACKUP.fullmatch(name) or created.get('inProgress') is not True:
        raise Refused('Unexpected native backup acknowledgment')
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        envelope = api.action('backup:status', session=session, query={'name': name})
        item = envelope.get(name) if isinstance(envelope, dict) else None
        if not isinstance(item, dict) or type(item.get('inProgress')) is not bool or item.get('message'):
            raise Refused('Native fixture backup failed or status is unknown')
        if not item['inProgress']:
            break
        time.sleep(0.5)
    else:
        raise Refused('Bounded native fixture backup timed out')
    status, payload = api.send('/api/backup:download', session=session, query={'name': name}, limit=MAX_ARCHIVE)
    if status != 200:
        raise Refused('Native fixture archive download failed')
    return name, native_archive(payload, filename, source_uploads, aes)


def seed(api, model, root, reader_login, *, upload=True):
    names = {'schoolOrganizations', 'schoolSites', 'schoolPeople'}
    for entry in model.REGISTRIES:
        if entry[0] in names:
            definition = model.collection(*entry)
            model.verify_collection(definition, {'data': api.action(
                'collections:apply', session=root, values=definition, expected=(200, 201))})
    organization = record_id(api.action('schoolOrganizations:create', session=root, expected=(200, 201),
                                         values={'title': ORG, 'code': 'ci-cf02-organization'}))
    public = api.action('schoolSites:create', session=root, expected=(200, 201),
                        values={'title': PUBLISHED, 'code': 'ci-cf02-visible', 'published': True,
                                'organizationId': organization})
    private = api.action('schoolSites:create', session=root, expected=(200, 201),
                         values={'title': PRIVATE, 'code': 'ci-cf02-hidden', 'published': False,
                                 'organizationId': organization})
    person = api.action('schoolPeople:create', session=root, expected=(200, 201), values={'title': PERSON})
    api.action('roles:create', session=root, expected=(200, 201), values={
        'name': READER, 'title': 'CF-02 CI scoped reader', 'allowConfigure': False, 'allowNewMenu': False,
        'default': False, 'strategy': {'actions': []}, 'snippets': ['!ui.*', '!pm', '!pm.*', '!app'],
    })
    scope = api.action('dataSources/main/rolesResourcesScopes:create', session=root, expected=(200, 201), values={
        'name': 'CF-02 CI only published site', 'resourceName': 'schoolSites', 'scope': {'published': {'$eq': True}},
    })
    api.action('roles:applyDataPermissions', session=root, query={'filterByTk': READER}, values={
        'dataSourceKey': 'main', 'resources': [{'name': 'schoolSites', 'usingActionsConfig': True,
            'actions': [{'name': 'view', 'fields': ['id', 'title'], 'scopeId': record_id(scope)}]}],
    })
    user = api.action('users:create', session=root, expected=(200, 201), values={
        'username': reader_login[0], 'password': reader_login[1], 'email': reader_login[0] + '@example.test',
        'nickname': 'CF-02 synthetic reader', 'roles': [READER],
    })
    evidence = {'public': record_id(public), 'private': record_id(private), 'person': record_id(person),
                'reader': record_id(user), 'organization': organization}
    if upload:
        status, body = api.multipart('attachments:create', 'cf02-fixture.txt', FILE_BODY, session=root)
        if status not in (200, 201):
            raise Refused('Native fixture attachment upload failed')
        attachment = decode(body)['data']
        filename = attachment.get('filename')
        if (not isinstance(filename, str) or not FILE.fullmatch(filename)
                or attachment.get('path') not in (None, '') or attachment.get('size') != len(FILE_BODY)):
            raise Refused('Unexpected synthetic attachment metadata')
        evidence.update({'attachment': record_id(attachment), 'filename': filename})
    return evidence


def check_reader(api, session, evidence, *, task=None):
    api.action('schoolSites:list', expected=DENIED)
    visible = api.action('schoolSites:list', session=session)
    if (not isinstance(visible, list) or len(visible) != 1 or record_id(visible[0]) != evidence['public']
            or visible[0].get('title') != PUBLISHED or set(visible[0]) - SITE_READER_FIELDS):
        raise Refused('Native reader data or projection differs from the expected scope')
    _, out = api.action('schoolSites:get', session=session, query={'filterByTk': evidence['private']},
                        expected=(200, 403, 404), with_status=True)
    if out is not None:
        raise Refused('Native scoped-out site was visible')
    api.action('schoolPeople:get', session=session, query={'filterByTk': evidence['person']}, expected=DENIED)
    api.action('schoolOrganizations:get', session=session, query={'filterByTk': evidence['organization']},
               expected=DENIED)
    api.action('schoolSites:update', session=session, query={'filterByTk': evidence['public']},
               values={'title': 'not authorized'}, expected=DENIED)
    for actor in (None, session):
        api.action('backups:list', session=actor, expected=DENIED)
        if task:
            api.action('backups:restoreStatus', session=actor, query={'task': task}, expected=DENIED)


def check_root_records(api, root, evidence):
    for resource, key, title in (('schoolPeople', 'person', PERSON), ('schoolOrganizations', 'organization', ORG),
                                 ('schoolSites', 'public', PUBLISHED), ('schoolSites', 'private', PRIVATE)):
        params = {'filterByTk': evidence[key]}
        if resource == 'schoolSites':
            params['appends'] = 'organization'
        row = api.action(resource + ':get', session=root, query=params)
        if record_id(row) != evidence[key] or row.get('title') != title:
            raise Refused('native privileged control did not match a known stored record')
        if resource == 'schoolSites' and (str(row.get('organizationId')) != evidence['organization']
                                         or record_id(row.get('organization')) != evidence['organization']):
            raise Refused('stored organization link did not round-trip')


def check_attachment(api, session, evidence):
    filename = evidence['filename']
    attachment = api.action('attachments:get', session=session, query={'filterByTk': evidence['attachment']})
    if (record_id(attachment) != evidence['attachment'] or attachment.get('filename') != filename
            or attachment.get('path') not in (None, '') or attachment.get('size') != len(FILE_BODY)):
        raise Refused('Restored native attachment metadata differs')
    status, content = api.send('/storage/uploads/' + filename, session=session, limit=len(FILE_BODY))
    if status != 200 or content != FILE_BODY:
        raise Refused('Native fixture attachment contents did not match')
