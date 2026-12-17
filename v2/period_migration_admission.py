"""Offline school-integrity migration admission for signed school installations and updates.

Not a standalone CLI. The signed installer/updater
must hold its operation lock, keep the gateway closed, stop the native service,
and own rollback before calling this helper. No arbitrary DB names or SQL.
"""
import os
from pathlib import Path
import subprocess

from domain_period_inventory import validate_inventory, validate_report_inventory
from school_period_migration import school_integrity_sql

HERE = Path(__file__).resolve().parent
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}
SERVICE = 'otkrytie.service'
EXPECTED_SERVICE = {'LoadState': 'loaded', 'ActiveState': 'inactive', 'SubState': 'dead'}
PSQL = ['/usr/sbin/runuser', '-u', 'postgres', '--', '/usr/bin/psql', '-XqAt',
        '-v', 'ON_ERROR_STOP=1', '--host=/var/run/postgresql', '--port=5432', '--dbname=otkrytie']
SENTINEL = b'OTKRYTIE_PERIOD_CHECKS_VERIFIED\n'
ADMISSION = '''DO $period_admission$
BEGIN
    IF current_database() <> 'otkrytie' OR session_user <> 'postgres' OR current_user <> 'postgres'
       OR current_setting('server_version_num')::integer NOT BETWEEN 170000 AND 179999 THEN
        RAISE EXCEPTION 'Unexpected period migration database or PostgreSQL version';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
                    WHERE d.datname=current_database() AND r.rolname='otkrytie'
                      AND pg_encoding_to_char(d.encoding)='UTF8' AND r.rolcanlogin
                      AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
                      AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)) THEN
        RAISE EXCEPTION 'Unexpected period migration database owner';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
                AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
        RAISE EXCEPTION 'Period migration database has active clients';
    END IF;
END;
$period_admission$;
SET LOCAL ROLE otkrytie;
'''


def scoped_sql(*, verify_only):
    sql = school_integrity_sql(verify_only=verify_only)
    anchor = 'SET LOCAL search_path = pg_catalog, pg_temp;\n'
    if sql.count(anchor) != 1:
        raise ValueError('Unexpected period SQL contract')
    return sql.replace(anchor, anchor + ADMISSION, 1) + "SELECT 'OTKRYTIE_PERIOD_CHECKS_VERIFIED';\n"


def call(runner, args, *, payload=None, timeout=15):
    result = runner(args, input=payload, env=dict(ENV), capture_output=True, timeout=timeout, check=False)
    if result.returncode != 0 or not isinstance(result.stdout, bytes):
        # No raw SQL errors, environment, credentials or row contents in logs.
        raise ValueError('Offline period admission command failed')
    return result.stdout


def require_stopped(runner):
    output = call(runner, ['/usr/bin/systemctl', 'show', '--property=LoadState,ActiveState,SubState', SERVICE])
    state = {}
    for line in output.decode('ascii').splitlines():
        key, sep, value = line.partition('=')
        if not sep or key in state:
            raise ValueError('Unexpected application service state')
        state[key] = value
    if state != EXPECTED_SERVICE:
        raise ValueError('Native application must be stopped')
    if call(runner, ['/usr/bin/ss', '-H', '-ltn', 'sport = :13000']).strip():
        raise ValueError('Native application listener still present')


def execute(*, verify_only=False, runner=None):
    if type(verify_only) is not bool or os.geteuid() != 0:
        raise ValueError('Expected root offline period migration mode')
    validate_inventory(HERE / 'school-model.py')
    validate_report_inventory(HERE / 'school-model.py')
    runner = subprocess.run if runner is None else runner
    modes = (True,) if verify_only else (False, True)
    for mode in modes:
        require_stopped(runner)
        if call(runner, list(PSQL), payload=scoped_sql(verify_only=mode).encode('utf-8'), timeout=180) != SENTINEL:
            raise ValueError('Missing period migration completion evidence')
    return True
