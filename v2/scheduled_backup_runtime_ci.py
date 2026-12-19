"""Owned hosted host driver for the isolated native schedule rehearsal."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

import api_key_rotation_runtime_ci as owned
import backup_attachment_ci as retained
import form_kind_reconcile_ci as tls
import native_restore_ci as prior_backup
import period_model_reapply_ci as model
import pre_workbook_runtime_ci as native
import scheduled_backup_ci as proof

HERE = Path(__file__).resolve().parent
PRIMARY = 'otkrytie_v2_ci'
ROLE = 'otkrytie_v2_ci'
DB = re.compile(r'otkrytie_ci_sched_([a-f0-9]{16})_([pn])(r?)', re.ASCII)
KEY = re.compile(r'[1-9][0-9]{0,18}', re.ASCII)
UNIT = re.compile(r'otkrytie-sched-ci-([a-f0-9]{16})-([pn])\.service', re.ASCII)
ENV = {'PATH': '/usr/lib/postgresql/17/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TZ': 'UTC'}
STOCK = HERE / 'scheduled-backup-stock.cjs'
STATE_TABLES = ('departments', 'roles', 'rolesUsers', 'rolesResources', 'rolesResourcesActions', 'dataSourcesRoles',
                'dataSourcesRolesResources', 'dataSourcesRolesResourcesActions', 'dataSourcesRolesResourcesScopes', 'systemSettings')
PROFILE_SQL = 'SELECT "packageName",enabled FROM public."applicationPlugins" ORDER BY "packageName";'

require = proof.require


@dataclass
class Lane:
    directory: Path
    database: str
    restore: str
    unit: str
    created: bool = False
    target_created: bool = False
    attempted: bool = False
    acknowledged: bool = False
    source_oid: str | None = None
    restore_oid: str | None = None


def projected(pg, sql):
    return proof.strict.document(pg(sql), 24 * 1024)


def opaque_id(value):
    return type(value) is str and bool(KEY.fullmatch(value)) and int(value) < 2**63


def database_id(database, postgres, *, restore=False, quiet=True):
    require(database == PRIMARY and not restore or DB.fullmatch(database) is not None
            and bool(DB.fullmatch(database)[3]) == restore, 'database outside owned synthetic scope')
    row = projected(postgres, "SELECT jsonb_build_array(oid::text,pg_get_userbyid(datdba),"
                    "pg_encoding_to_char(encoding),datistemplate,datallowconn,"
                    "(SELECT count(*) FROM pg_stat_activity a WHERE a.datid=d.oid)) "
                    f"FROM pg_database d WHERE datname='{database}'")
    require(type(row) is list and len(row) == 6 and opaque_id(row[0])
            and row[1:5] == [ROLE, 'UTF8', False, True] and type(row[5]) is int
            and (not quiet or row[5] == 0), 'not the exact owned and drained database')
    return row[0]


def require_key_free(pg):
    # Both stock tables are business data, so the native dump could otherwise
    # include their raw credentials. Count only; never project key values.
    counts = projected(pg, """SELECT jsonb_build_array(
        (SELECT count(*) FROM ONLY public."apiKeys"),
        (SELECT count(*) FROM ONLY public."tokenBlacklist"));""")
    require(type(counts) is list and len(counts) == 2 and all(type(n) is int and n == 0 for n in counts),
            'fixture is not proven key-free; no backup admission')


def snapshots(pg):
    # Full rows in these bounded registries; no tokens, accounts, secret data
    # or identities cross the log boundary. Scope both stock ACL layouts.
    tables = ','.join(
        f"'{name}', (SELECT jsonb_build_array(count(*), encode(sha256("
        f"convert_to(coalesce(jsonb_agg(j ORDER BY j)::text, '[]'), 'UTF8')), 'hex')) "
        f"FROM (SELECT to_jsonb(s) j FROM ONLY public.\"{name}\" s LIMIT 1025) b)"
        for name in STATE_TABLES)
    result = projected(pg, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL statement_timeout='5s'; "
                       f"SELECT jsonb_build_object({tables}); COMMIT;")
    require(type(result) is dict and set(result) == set(STATE_TABLES) and all(type(v) is list and len(v) == 2
            and type(v[0]) is int and 0 <= v[0] <= 1024 and type(v[1]) is str and re.fullmatch('[a-f0-9]{64}', v[1])
            for v in result.values()) and result['departments'][0] == 2 and result['roles'][0] >= 3,
            'unexpected bounded synthetic ACL or native department inventory')
    departments = projected(pg, """SELECT jsonb_agg(jsonb_build_array(id::text,title,"parentId"::text) ORDER BY id)
                                    FROM ONLY public.departments;""")
    require(type(departments) is list and len(departments) == 2
            and all(type(r) is list and len(r) == 3 and opaque_id(r[0]) for r in departments)
            and departments[0][0] != departments[1][0]
            and departments[0][1:] == ['Синтетическая организация', None]
            and departments[1][1:] == ['Переименованный корпус', departments[0][0]], 'known native parent/child rows differ')
    return result, departments


def attachments(pg, total):
    rows = projected(pg, """SELECT coalesce(jsonb_agg(jsonb_build_object(
      'id',a.id::text,'name',a.filename,'path',a.path,'size',a.size,'type',a.mimetype,
      'isLogo',EXISTS (SELECT 1 FROM ONLY public."systemSettings" sys WHERE sys.id=1 AND sys."logoId"=a.id),
      'rowSha',encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),
      'storageType',s.type,'storageOptions',s.options) ORDER BY a.id),'[]'::jsonb)
      FROM (SELECT * FROM ONLY public.attachments ORDER BY id LIMIT 4) a
      LEFT JOIN ONLY public.storages s ON s.id=a."storageId";""")
    require(type(total) is int and total in (2, 3) and type(rows) is list and len(rows) == total,
            'unexpected complete native attachment inventory')
    result = {}
    for row in rows:
        require(type(row) is dict and set(row) == {'id','name','path','size','type','rowSha','storageType','storageOptions','isLogo'}
                and opaque_id(row['id']) and type(row['name']) is str
                and (row['isLogo'] is True and row['type'] == 'image/png' and row['size'] == proof.LOGO_SIZE
                     and proof.LOGO_NAME.fullmatch(row['name']) or row['isLogo'] is False and row['type'] == 'text/plain'
                     and row['size'] in (len(retained.PAYLOAD), len(proof.PAYLOAD))
                     and proof.FILENAME.fullmatch(row['name']))
                and row['path'] in ('', None) and row['storageType'] == 'local'
                and type(row['rowSha']) is str and re.fullmatch(r'[a-f0-9]{64}', row['rowSha'])
                and type(row['storageOptions']) is dict
                and row['storageOptions'].get('documentRoot') in (None, '', 'storage/uploads')
                and type(row['size']) is int
                and row['name'] not in result, 'not the ordinary local attachment mapping')
        result[row['name']] = row
    require(len({r['id'] for r in rows}) == total and sum(r['isLogo'] for r in rows) == 1,
            'duplicate attachment identity or absent exact stock logo')
    return result


def sql_settings(pg, *, disabled=False):
    row = projected(pg, """SELECT coalesce(jsonb_agg(to_jsonb(s) - 'createdAt' - 'updatedAt'),'[]'::jsonb)
                            FROM (SELECT * FROM ONLY public."backupSettings" LIMIT 2) s;""")
    require(type(row) is list and len(row) == 1, 'unexpected physical backup singleton')
    return proof.read_policy(row[0], disabled=disabled)


def directory(path):
    return tls.private_gateway_directory(path)


def write_new(target, data):
    with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), 'wb') as out:
        out.write(data)


def upload_state(root, expected):
    directory(root)
    require({entry.name for entry in root.iterdir()} == set(expected), 'unexpected native upload files')
    for name, blob in expected.items():
        require(proof.private_bytes(root / name, len(blob)) == blob, 'known retained/native local file differs')


def source_inode(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def seed_input(root, leaf, maximum):
    require(leaf in (prior_backup.ARCHIVE, prior_backup.EVIDENCE), 'unexpected prior native backup input')
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with os.fdopen(os.open(leaf, flags, dir_fd=root), 'rb') as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink == 1
                    and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= maximum,
                    'prior native backup input is not an exact private regular file')
            identity = source_inode(before)
            yield stream, identity, before.st_size
            require(source_inode(os.fstat(stream.fileno())) == identity
                    and source_inode(os.stat(leaf, dir_fd=root, follow_symlinks=False)) == identity,
                    'prior native backup input changed during verification')
    except OSError:
        raise ValueError('Scheduled backup: prior native backup input unavailable safely') from None


def read_primary_seed(work, text, logo, tables):
    # Consume the previous CF-02 restored-evidence/stock ZIP pair from the
    # exact stopped fixture, not its ordinary uploads directory. Never open
    # the earlier archive's application-key or database member in this step.
    require(type(text) is str and proof.FILENAME.fullmatch(text) and type(logo) is str
            and proof.LOGO_NAME.fullmatch(logo), 'unexpected prior native backup attachment names')
    directory(work)
    tname, lname = 'uploads/' + text, 'uploads/' + logo
    with ExitStack() as closing:
        try:
            root = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError:
            raise ValueError('Scheduled backup: stopped primary work directory unavailable safely') from None
        closing.callback(os.close, root)
        info = os.fstat(root)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                'stopped primary work directory is not private')
        with seed_input(root, prior_backup.EVIDENCE, 4096) as (handle, record_id, length):
            receipt = handle.read(4097)
            require(len(receipt) == length, 'prior native backup receipt length differs')
            record = proof.strict.document(receipt, 4097)
            require(type(record) is dict and set(record) == {'schema', 'archive_sha256', 'attachment', 'tables'}
                    and type(record['schema']) is int and record['schema'] == 1
                    and record['attachment'] == tname and type(record['archive_sha256']) is str
                    and re.fullmatch('[a-f0-9]{64}', record['archive_sha256'])
                    and type(tables) is dict and set(tables) == set(prior_backup.TABLES) and record['tables'] == tables,
                    'prior native backup evidence differs from the restored/stopped database')
        with seed_input(root, prior_backup.ARCHIVE, proof.MAX_ARCHIVE) as (handle, zip_id, length):
            digest = hashlib.sha256()
            while length:
                chunk = handle.read(min(length, 256 * 1024))
                require(chunk, 'prior native backup ended early')
                digest.update(chunk)
                length -= len(chunk)
            require(not handle.read(1) and digest.hexdigest() == record['archive_sha256'],
                    'prior native backup digest differs from its receipt')
            handle.seek(0)
            try:
                with zipfile.ZipFile(handle) as archive:
                    entries = archive.infolist()
                    names = {item.filename for item in entries}
                    expected = {'_metadata.json', 'data', tname, lname}
                    # Scope a possible stock application AES entry to its
                    # exact central-directory name/size; never decompress it.
                    require(len(names) == len(entries) and names in (expected, expected | {'aes_key.dat'})
                            and not archive.comment and sum(x.file_size for x in entries) <= proof.MAX_DUMP
                            and all(not x.is_dir() and not x.flag_bits & 1 and not x.comment
                                    and stat.S_IFMT(x.external_attr >> 16) in (0, stat.S_IFREG)
                                    and x.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for x in entries),
                            'unexpected prior native backup member inventory')
                    require(0 < archive.getinfo('_metadata.json').file_size <= proof.MAX_JSON
                            and 5 < archive.getinfo('data').file_size <= proof.MAX_DUMP
                            and ('aes_key.dat' not in names or archive.getinfo('aes_key.dat').file_size == 32)
                            and archive.getinfo(tname).file_size == len(retained.PAYLOAD)
                            and archive.getinfo(lname).file_size == proof.LOGO_SIZE,
                            'unexpected prior native backup member bounds')
                    with archive.open(tname) as member:
                        text_bytes = member.read(len(retained.PAYLOAD) + 1)
                    with archive.open(lname) as member:
                        logo_bytes = member.read(proof.LOGO_SIZE + 1)
                    require(text_bytes == retained.PAYLOAD and len(logo_bytes) == proof.LOGO_SIZE
                            and hashlib.sha256(logo_bytes).hexdigest() == proof.LOGO_SHA,
                            'prior native backup seed bytes differ from the fixed attachments')
            except (OSError, RuntimeError, EOFError, zipfile.BadZipFile, NotImplementedError):
                raise ValueError('Scheduled backup: invalid prior native seed ZIP/CRC') from None
        return {text: text_bytes, logo: logo_bytes}, (record_id, zip_id, record['archive_sha256'])


def device_state(work, pg, archive_pg):
    rows = attachments(pg, 2)
    text = next(n for n, row in rows.items() if row['isLogo'] is False)
    logo = next(n for n, row in rows.items() if row['isLogo'] is True)
    require(rows[text]['size'] == len(retained.PAYLOAD), 'wrong prior attachment witness')
    seeds, evidence = read_primary_seed(work, text, logo, prior_backup.snapshot(archive_pg))
    return text, logo, seeds, rows, evidence


def gateway_config(folder):
    require(re.fullmatch(r'/[A-Za-z0-9_.\/-]+', str(folder)), 'unsafe scoped TLS path')
    routes = '\n'.join(f'location = /api/{action} {{ if ($request_method != {method}) {{ return 405; }} '
                       f'proxy_pass http://127.0.0.1:{proof.APP_PORT}; }}'
                       for method, actions in (('GET', proof.GETS), ('POST', proof.POSTS)) for action in actions)
    temp = '\n'.join(f'{name}_temp_path {folder}/tmp;' for name in
                     ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
    return f"""worker_processes 1;
pid {folder}/https.pid;
error_log /dev/null crit;
events {{ worker_connections 64; }}
http {{
 access_log off;
 {temp}
 server {{
  listen 127.0.0.1:{proof.TLS_PORT} ssl;
  server_name 127.0.0.1;
  ssl_certificate {folder}/trust.pem;
  ssl_certificate_key {folder}/fixture.key;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_tickets off;
  if ($host != 127.0.0.1) {{ return 421; }}
  client_max_body_size 16k;
  client_body_timeout 5s;
  proxy_http_version 1.1;
  proxy_set_header Host 127.0.0.1:{proof.TLS_PORT};
  proxy_set_header X-Forwarded-Proto https;
  proxy_set_header Connection "";
  proxy_next_upstream off;
  proxy_connect_timeout 3s;
  proxy_read_timeout 10s;
  proxy_buffering off;
  {routes}
  location / {{ return 404; }}
 }}
}}
"""


@contextmanager
def gateway(lane, nginx, listener=native.listener):
    require(nginx.is_file() and nginx.resolve(strict=True) == nginx and not listener(proof.TLS_PORT),
            'isolated scheduling HTTPS port unavailable')
    folder = lane.directory / 'tls'
    folder.mkdir(mode=0o700)
    directory(folder)
    (folder / 'tmp').mkdir(mode=0o700)
    trust = folder / 'trust.pem'
    key = folder / 'fixture.key'
    config = folder / 'nginx.conf'
    result = subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
          '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
          '-addext', 'extendedKeyUsage=serverAuth', '-out', trust, '-keyout', key],
          env=ENV, cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
    require(result.returncode == 0 and stat.S_IMODE(key.stat().st_mode) == 0o600,
            'isolated scheduling HTTPS identity not generated')
    write_new(config, gateway_config(folder).encode('ascii'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(trust))
    leaf = ssl.PEM_cert_to_DER_cert(trust.read_text(encoding='ascii'))
    process = subprocess.Popen([nginx, '-e', '/dev/null', '-p', folder, '-c', config, '-g', 'daemon off;'],
          env=ENV, cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        deadline = time.monotonic() + 8
        while True:
            require(process.poll() is None and time.monotonic() < deadline, 'isolated scheduling HTTPS did not start')
            try:
                with socket.create_connection(('127.0.0.1', proof.TLS_PORT), timeout=.4) as sock:
                    with context.wrap_socket(sock, server_hostname='127.0.0.1') as wire:
                        require(wire.getpeercert(binary_form=True) == leaf, 'not the exact owned TLS authority')
                break
            except OSError:
                time.sleep(.08)
        yield proof.Wire(urllib.request.build_opener(urllib.request.ProxyHandler({}), tls.NoRedirect(),
                                                      urllib.request.HTTPSHandler(context=context)))
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=8)
        require(not listener(proof.TLS_PORT), 'isolated scheduling HTTPS stop not proved')


def server_env(private):
    return ENV | {'APP_ENV_PATH': str(private / 'runtime.env'), 'STORAGE_PATH': str(private / 'storage'),
                  'APP_AES_SECRET_KEY_PATH': str(private / 'home/stock-aes'), 'HOME': str(private / 'home'),
                  'TMPDIR': str(private / 'tmp'), 'NODE_ENV': 'production', 'CI': 'true', 'APP_ENV': 'production',
                  'APP_HOST': '127.0.0.1', 'APP_PORT': str(proof.APP_PORT), 'LOGGER_TRANSPORT': 'file',
                  'LOGGER_FORMAT': 'json', 'LOGGER_LEVEL': 'info', 'DB_LOGGING': 'off'}


class Host:
    db_args = owned.DB_ARGS
    pg = staticmethod(native.postgres)
    query = staticmethod(native.query)
    listener = staticmethod(native.listener)

    def launch(self, lane, review, app, node):
        require(UNIT.fullmatch(lane.unit), 'unowned app startup')
        native.assert_private_app(app, node)
        command = ['sudo', 'systemd-run', '--quiet', '--unit=' + lane.unit, '--uid=' + str(os.getuid()),
                   '--gid=' + str(os.getgid()), '--working-directory=' + str(app),
                   '--property=IPAddressDeny=any', '--property=IPAddressAllow=localhost',
                   '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=',
                   '--property=ProtectSystem=strict', '--property=ReadWritePaths=' + str(lane.directory),
                   '--property=ReadOnlyPaths=' + str(review), '--property=PrivateTmp=yes',
                   '--property=RuntimeMaxSec=180', '--property=TimeoutStopSec=8', '--property=KillMode=control-group',
                   '--property=LimitCORE=0', '--property=StandardOutput=null', '--property=StandardError=null',
                   '--property=UMask=0077', '/usr/bin/env', '-i',
                   *(f'{k}={v}' for k, v in server_env(lane.directory).items()),
                   node, '--preserve-symlinks', str(STOCK)]
        native.run(command, timeout=22)

    def stop(self, lane):
        require(UNIT.fullmatch(lane.unit), 'unknown synthetic scheduling unit')
        try:
            stopped = native.run(['sudo', 'systemctl', 'stop', lane.unit], timeout=35, must_pass=False)
            info = native.run(['sudo', 'systemctl', 'show', '--property=LoadState,ActiveState,MainPID,ControlPID', lane.unit],
                              timeout=10)
            jobs = native.run(['sudo', 'systemctl', 'list-jobs', '--no-pager', '--no-legend', '--full', lane.unit], timeout=10)
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
        return owned.stopped_evidence(stopped, info, jobs)


def ready(lane, host):
    deadline = time.monotonic() + 40
    marker = lane.directory / 'stock-schedule.ready'
    while time.monotonic() < deadline:
        rows = host.listener(proof.APP_PORT)
        if rows and marker.is_file():
            require(len(rows) == 1 and f'127.0.0.1:{proof.APP_PORT}'.encode('ascii') in rows[0].split() and
                    proof.private_bytes(marker, len(proof.READY)) == proof.READY, 'native file inventory or listener differs')
            return
        time.sleep(.2)
    raise ValueError('Scheduled backup: owned stock app did not start with the exact native profile')


def retire(lane, host):
    # Do not drop a database or remove code/storage if shutdown is uncertain.
    # The independent workspace is also outside the main smoke EXIT trap.
    match = UNIT.fullmatch(lane.unit)
    require(match and lane.database == 'otkrytie_ci_sched_' + match[1] + '_' + match[2]
            and lane.restore == lane.database + 'r' and lane.directory.name == ('present' if match[2] == 'p' else 'missing'),
            'unowned scheduling cleanup')
    if lane.attempted:
        require(host.stop(lane) and lane.acknowledged, 'owned stock shutdown uncertain; isolated files retained')
    require(not any(host.listener(p) for p in (proof.APP_PORT, proof.TLS_PORT)), 'fixture listener remains; no cleanup')
    for database, created, admitted in ((lane.restore, lane.target_created, lane.restore_oid),
                                        (lane.database, lane.created, lane.source_oid)):
        if created:
            require(admitted and database_id(database, lambda sql: host.query('postgres', sql),
                                             restore=(database == lane.restore)) == admitted,
                    'owned database identity changed or was not proved; no cleanup')
            host.pg('dropdb', *host.db_args, database)  # Deliberately not --force.
            require(host.query('postgres', f"SELECT count(*) FROM pg_database WHERE datname='{database}'") == b'0',
                    'owned scheduling database drop not confirmed')
        else:
            require(host.query('postgres', f"SELECT count(*) FROM pg_database WHERE datname='{database}'") == b'0',
                    'unacknowledged scheduling database; isolated files retained')


def verify_dump(host, lane, raw, states, rows, armed, source_id):
    postgres = lambda statement: host.query('postgres', statement)
    host.pg('createdb', *host.db_args, '-T', 'template0', '-E', 'UTF8', '-O', ROLE, lane.restore)
    lane.target_created = True
    target_id = lane.restore_oid = database_id(lane.restore, postgres, restore=True)
    require(target_id != source_id and target_id != database_id(PRIMARY, postgres), 'restore target is not independent')
    pg = lambda sql: host.query(lane.restore, sql)
    host.pg('pg_restore', *host.db_args, '--no-owner', '--no-privileges', '--role=' + ROLE,
            '--exit-on-error', '--single-transaction', '-d', lane.restore, data=raw, timeout=70)
    require_key_free(pg)
    require(snapshots(pg) == states and attachments(pg, 3) == rows and sql_settings(pg) == armed
            and database_id(lane.restore, postgres, restore=True) == target_id,
            'actual archived PostgreSQL rows, attachment references or settings differ')


def exercise_lane(lane, host, wire, login, snapshot, remembered, old, logo, logo_bytes, *, negative):
    username, password = login
    session = wire.json('auth:signIn', values={'account': username, 'password': password})
    require(type(session) is dict and type(session.get('token')) is str, 'missing root test credential')
    token = session['token']
    role = wire.json('roles:check', token=token)
    require(type(role) is dict and role.get('role') == 'root' and role.get('allowAll') is True,
            'not the authorized synthetic root session')
    pg = lambda sql: host.query(lane.database, sql)
    require(attachments(pg, 2) == remembered and snapshots(pg) == snapshot, 'cloned fixture state differs before upload')
    upload = lane.directory / 'storage/uploads'
    prior = {old: retained.PAYLOAD, logo: logo_bytes}
    upload_state(upload, prior)
    item = proof.upload(wire, token)
    new = item['filename']
    rows = attachments(pg, 3)
    require(new != old and set(rows) == {old, logo, new} and {n: rows[n] for n in prior} == remembered
            and rows[new]['id'] == str(item.get('id')) and rows[new]['size'] == len(proof.PAYLOAD),
            'new stock attachment did not bind to the one added row')
    present = prior | {new: proof.PAYLOAD}
    upload_state(upload, present)
    if negative:
        (upload / new).unlink()  # Only the just-verified exact synthetic file; not its record.
        del present[new]
        upload_state(upload, present)
        require(attachments(pg, 3) == rows, 'missing-file input lost its native attachment row')
    log = lane.directory / 'storage/logs/main/system.log'
    archive_dir = directory(lane.directory / 'storage/backups/main')
    stage_dir = directory(lane.directory / 'storage/tmp/backups/main')
    wire.deny('backups:list')
    wire.deny('backupSettings:get/1')
    def read_settings():
        return proof.read_policy(wire.json('backupSettings:get/1', token=token))
    original = read_settings()
    require(original == sql_settings(pg, disabled=True), 'stock settings do not match the physical singleton')
    require_key_free(pg)
    epoch, name, armed = proof.stable_tick(wire, token, archive_dir, stage_dir, log, original, read_settings)
    wire.deny('backups:download', {'filterByTk': name})
    raw = wire.download(name, token)
    physical = proof.private_bytes(archive_dir / name, proof.MAX_ARCHIVE)
    require(len(raw) == len(physical) and hashlib.sha256(physical).digest() == hashlib.sha256(raw).digest(),
            'downloaded archive differs from exact owned native file')
    sidecar = proof.private_bytes(archive_dir / (name.removesuffix('.nbdata') + proof.MANIFEST), proof.MAX_JSON)
    if negative:
        # Observe the actual partially usable archive and its real PG member.
        # The same affirmative verifier must categorically refuse it.
        dump = proof.archive_data(raw, sidecar, old, logo, new, prove_missing=True)
        try:
            proof.archive_data(raw, sidecar, old, logo, new)
        except proof.MissingFixtureAttachment:
            pass
        else:
            raise ValueError('Scheduled backup: incomplete archive was incorrectly accepted')
    else:
        dump = proof.archive_data(raw, sidecar, old, logo, new)
    source_id = database_id(lane.database, lambda sql: host.query('postgres', sql), quiet=False)
    require(source_id == lane.source_oid, 'synthetic live database identity changed')
    verify_dump(host, lane, dump, snapshot, rows, armed, source_id)
    require_key_free(pg)
    require(attachments(pg, 3) == rows and snapshots(pg) == snapshot and sql_settings(pg, disabled=True) == original
            and proof.output_state(archive_dir, stage_dir, epoch) == name and
            proof.timer_markers(log) == [proof.expected_log(epoch)] and
            hashlib.sha256(proof.private_bytes(archive_dir / name, proof.MAX_ARCHIVE)).digest() == hashlib.sha256(raw).digest()
            and proof.private_bytes(archive_dir / (name.removesuffix('.nbdata') + proof.MANIFEST), proof.MAX_JSON) == sidecar,
            'native source records, ACL, settings, or retained archive changed')
    upload_state(upload, present)
    if negative:
        print('BAK-05/CF-02: second real timer left an idle downloadable partial archive; PG row recovered, missing file refused', flush=True)
    else:
        print('BAK-05/CF-02: first real timer downloaded one exact archive; all three attachment SHA checks and isolated PG restore passed', flush=True)


def exercise(work, workspace, node, nginx, login, password, host, *, db_port=5432):
    # Hosted entry admits exact /opt source and signed toolchain. The scratch
    # component may supply its already isolated PostgreSQL 17 host driver;
    # no alternate production launcher, HTTP route or restore mode is shipped.
    directory(workspace)
    source = work / 'app'
    profile = model.load_module('schedule_profile_ci', 'configure-plugins.py')
    bootstrap = model.load_module('schedule_bootstrap_ci', 'bootstrap-app.py')
    postgres = lambda sql: host.query('postgres', sql)
    source_pg = lambda sql: host.query(PRIMARY, sql)
    # CF-02 hashed the exact psql stdout, including its final LF.
    archive_pg = lambda sql: host.pg('psql', '-XAt', *host.db_args, '-v', 'ON_ERROR_STOP=1', '-d', PRIMARY, '-c', sql)
    source_id = database_id(PRIMARY, postgres)
    require_key_free(source_pg)
    model.check_profile(source_pg, profile)
    profile_rows = source_pg(PROFILE_SQL)
    source_policy = sql_settings(source_pg, disabled=True)
    snapshot = snapshots(source_pg)
    old, logo, seeds, remembered, prior_evidence = device_state(work, source_pg, archive_pg)
    native.assert_pinned_package(source / 'node_modules/@nocobase/plugin-backups', 'plugin-backups')
    state = native.shared_source_state(source)
    review = owned.retain_dependency_source(source, workspace, state)
    nonce = secrets.token_hex(8)
    for suffix, label in (('p', 'present'), ('n', 'missing')):
        database = 'otkrytie_ci_sched_' + nonce + '_' + suffix
        lane = Lane(workspace / label, database, database + 'r', 'otkrytie-sched-ci-' + nonce + '-' + suffix + '.service')
        lane.directory.mkdir(mode=0o700)
        try:
            require(not any(host.listener(port) for port in (13000, 13002, 13003, 13004, proof.APP_PORT, 18443, proof.TLS_PORT))
                    and database_id(PRIMARY, postgres) == source_id, 'source or another stock fixture is still running')
            require_key_free(source_pg)
            host.pg('createdb', *host.db_args, '-T', PRIMARY, '-O', ROLE, lane.database)
            lane.created = True
            lane.source_oid = database_id(lane.database, postgres)
            require(lane.source_oid != source_id, 'source used as scheduling fixture')
            pg = lambda sql: host.query(lane.database, sql)
            require_key_free(pg)
            require(pg(PROFILE_SQL) == profile_rows and sql_settings(pg, disabled=True) == source_policy,
                    'pre-upgrade stock plugin profile or initial default schedule differs')
            app = native.prepare_app(lane.directory, review)
            for child in ('storage', 'home', 'tmp', 'storage/backups', 'storage/backups/main', 'storage/tmp',
                          'storage/tmp/backups', 'storage/tmp/backups/main', 'storage/uploads'):
                (lane.directory / child).mkdir(mode=0o700)
            for name, blob in seeds.items():
                write_new(lane.directory / 'storage/uploads' / name, blob)
            values = bootstrap.runtime_values(lane.database, ROLE, proof.APP_PORT, password, login[0])
            values['DB_PORT'] = str(db_port)
            bootstrap.write_runtime(lane.directory / 'runtime.env', values)
            lane.attempted = True
            host.launch(lane, review, app, node)
            lane.acknowledged = True
            ready(lane, host)
            with gateway(lane, nginx, host.listener) as wire:
                exercise_lane(lane, host, wire, login, snapshot, remembered, old, logo, seeds[logo], negative=(suffix == 'n'))
        finally:
            retire(lane, host)
        require_key_free(source_pg)
        require(database_id(PRIMARY, postgres) == source_id and snapshots(source_pg) == snapshot
                and device_state(work, source_pg, archive_pg) == (old, logo, seeds, remembered, prior_evidence)
                and source_pg(PROFILE_SQL) == profile_rows
                and sql_settings(source_pg, disabled=True) == source_policy and native.shared_source_state(source) == state,
                'stopped pre-upgrade source fixture changed')
    print('BAK-05/CF-02: original settings, source rows and ACL, retained files and exact owned shutdown verified', flush=True)


def main():
    os.umask(0o077)
    require(os.geteuid() != 0 and os.environ.get('GITHUB_ACTIONS') == 'true'
            and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and len(sys.argv) == 2,
            'disposable hosted runner only')
    work = Path(sys.argv[1])
    require(work.resolve(strict=True) == work and work.parent == Path('/opt')
            and re.fullmatch(r'otkrytie-v2-ci\.[a-zA-Z0-9]{6}', work.name)
            and Path.cwd() == work / 'app', 'not the stopped primary smoke path')
    login = (os.environ.get('INIT_ROOT_USERNAME'), os.environ.get('INIT_ROOT_PASSWORD'))
    password = os.environ.get('DB_PASSWORD')
    require(login[0] == 'School_ci' and type(login[1]) is str and owned.proof.HOSTED_PASSWORD.fullmatch(login[1])
            and type(password) is str and re.fullmatch(r'[a-f0-9]{48}', password), 'unexpected synthetic runtime credentials')
    node = Path(shutil.which('node') or '/dev/null').resolve(strict=True)
    require(node.is_file() and node.stat().st_size == tls.runtime_pin.NODE_LEN, 'reviewed Node runtime missing')
    with node.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == tls.runtime_pin.NODE_SHA, 'Node runtime differs from pin')
    workspace = directory(Path(tempfile.mkdtemp(prefix='otkrytie-sched-ci-', dir=owned.staging_root(work))))
    nginx = Path('/usr/sbin/nginx').resolve(strict=True)
    try:
        exercise(work, workspace, node, nginx, login, password, Host())
    except (OSError, ValueError, subprocess.SubprocessError):
        # A failed launch or teardown may still have a live runtime. Keep the
        # independently-owned private tree rather than deleting dependencies.
        print('Scheduled backup: isolated fixture retained on refusal; no force', file=sys.stderr)
        raise
    else:
        shutil.rmtree(workspace)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(str(error) if type(error) is ValueError and str(error).startswith('Scheduled backup:')
              else 'Scheduled backup: private native fixture operation failed', file=sys.stderr)
        raise SystemExit(1) from None
