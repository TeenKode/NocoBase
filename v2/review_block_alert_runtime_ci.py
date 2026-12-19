"""New fixed loopback TLS facade of the already isolated native workbook app."""
from contextlib import contextmanager
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import ssl
import stat
import subprocess
import time
import urllib.request

import form_kind_reconcile_ci as existing
import pre_workbook_runtime_ci as native
import review_block_alert_ci as proof

APP_PORT, HTTPS_PORT = 13003, 18443
PROPS = {b'ActiveState', b'MainPID', b'WorkingDirectory', b'User', b'ProtectSystem', b'ReadWritePaths'}


def scoped_gateway_config(folder, get, post):
    proof.require(folder.is_absolute() and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(folder)),
                  'unsafe TLS fixture directory')
    def proxy(location, method):
        return (f'location {location} {{ if ($request_method != {method}) {{ return 405; }} '
                f'proxy_pass http://127.0.0.1:{APP_PORT}; }}')
    routes = [proxy('= /api/' + a, 'GET') for a in sorted(get)]
    routes += [proxy('= /api/' + a, 'POST') for a in sorted(post)]
    routes += [proxy('~ "^/api/' + proof.NODE_PATH + action + '$"', method)
               for action, method in (('list', 'GET'), ('create', 'POST'))]
    temp = '\n'.join(f'{label}_temp_path {folder}/tmp;' for label in
                     ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
    return f"""worker_processes 1;
pid {folder}/https.pid;
error_log /dev/null crit;
events {{ worker_connections 64; }}
http {{
 access_log off;
 {temp}
 server {{
  listen 127.0.0.1:{HTTPS_PORT} ssl;
  server_name 127.0.0.1;
  ssl_certificate {folder}/trust.pem;
  ssl_certificate_key {folder}/fixture.key;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_tickets off;
  if ($host != 127.0.0.1) {{ return 421; }}
  client_max_body_size 16k;
  client_body_timeout 5s;
  proxy_http_version 1.1;
  proxy_set_header Host 127.0.0.1:{HTTPS_PORT};
  proxy_set_header X-Forwarded-Proto https;
  proxy_set_header Connection "";
  proxy_next_upstream off;
  proxy_connect_timeout 3s;
  proxy_read_timeout 8s;
  proxy_buffering off;
  {chr(10).join(routes)}
  location / {{ return 404; }}
 }}
}}
"""


def gateway_config(folder):
    return scoped_gateway_config(folder, proof.GET, proof.POST)


@contextmanager
def gateway(folder, nginx, *, config=gateway_config):
    proof.require(os.geteuid() != 0 and nginx.is_file() and nginx.resolve(strict=True) == nginx
                  and not existing.https_listener(), 'exact private TLS executable or listener unavailable')
    folder.mkdir(mode=0o700)
    existing.private_gateway_directory(folder)
    (folder / 'tmp').mkdir(mode=0o700)
    trust, key, conf = (folder / name for name in ('trust.pem', 'fixture.key', 'nginx.conf'))
    made = subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                           '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                           '-addext', 'extendedKeyUsage=serverAuth', '-out', trust, '-keyout', key],
                          env=existing.ENV, cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=15, check=False)
    proof.require(made.returncode == 0 and not key.is_symlink() and stat.S_IMODE(key.stat().st_mode) == 0o600,
                  'failed to create owned private TLS certificate')
    existing.capture_fixture.write_private(conf, config(folder).encode('ascii'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(trust))
    pin = ssl.PEM_cert_to_DER_cert(trust.read_text(encoding='ascii'))
    proc = subprocess.Popen([nginx, '-e', '/dev/null', '-p', folder, '-c', conf, '-g', 'daemon off;'],
                            env=existing.ENV, cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        until = time.monotonic() + 8
        while True:
            proof.require(proc.poll() is None and time.monotonic() < until, 'owned TLS sidecar did not start')
            try:
                with socket.create_connection(('127.0.0.1', HTTPS_PORT), timeout=.4) as plain:
                    with context.wrap_socket(plain, server_hostname='127.0.0.1') as tls:
                        proof.require(tls.getpeercert(binary_form=True) == pin, 'wrong exact fixture TLS peer')
                break
            except OSError:
                time.sleep(.07)
        yield urllib.request.build_opener(urllib.request.ProxyHandler({}), existing.NoRedirect(),
                                         urllib.request.HTTPSHandler(context=context))
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=4)
        proof.require(not existing.https_listener(), 'owned TLS listener not verified stopped; no destructive cleanup')


def verify(database, app, root, reviewers, query, unit):
    """Hosted hook. Never available on main or the .65 key runtime."""
    proof.require(os.geteuid() != 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
                  == ('true', 'github-hosted') and proof.SCRATCH_DB.fullmatch(database),
                  'not the exact hosted disposable workbook fixture')
    boundary = app.parent
    work = boundary.parent.parent
    suffix = database.removeprefix('otkrytie_ci_xlsx_')
    proof.require(app.name == 'app' and app.resolve(strict=True) == app and boundary.name == 'pre-workbook'
                  and existing.private_gateway_directory(boundary) == boundary
                  and boundary.parent.name == 'period-lifecycle' and work.parent == Path('/opt')
                  and re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', work.name)
                  and Path.cwd() == work / 'app' and unit == f'otkrytie-pre-xlsx-ci-{suffix}-server.service',
                  'workspace, exact service or database identity differs')

    def host():
        raw = native.run(['sudo', 'systemctl', 'show', '--property=' +
                          ','.join(name.decode('ascii') for name in sorted(PROPS)), unit], timeout=12)
        proof.require(existing.admitted_unit(native.unit_properties(raw, PROPS), app, os.geteuid(),
                                             pwd.getpwuid(os.geteuid()).pw_name)
                      and [line.split()[3] for line in native.listener(APP_PORT)] == [b'127.0.0.1:13003']
                      and not any(native.listener(p) for p in (13000, 13002, 13004, 13005, HTTPS_PORT))
                      and native.query('postgres', f"SELECT DISTINCT usename FROM pg_stat_activity "
                                                   f"WHERE datname='{database}' AND backend_type='client backend'")
                      == database.encode('ascii'), 'wrong source app, network/write bounds or database')
    host()
    with gateway(boundary / 'review-block-alert', Path('/usr/sbin/nginx')) as opener:
        proof.exercise(proof.Wire(opener), query, database, root, reviewers)
    host()
    print('PROC-01: isolated stock HTTPS sidecar stopped before disposing its private native app and database', flush=True)
