"""The separate route window of the same already-contained synthetic service."""
import os
from pathlib import Path
import pwd
import re
import time

import form_kind_reconcile_ci as owned
import pre_workbook_runtime_ci as native
from review_block_alert_ci import SCRATCH_DB
import review_block_alert_runtime_ci as transport
import review_deadline_ci as deadline

APP, TLS = 13003, 18443
STAMP = b'ActiveEnterTimestampMonotonic'
PROPS = transport.PROPS | {STAMP}


def gateway_config(folder):
    return transport.scoped_gateway_config(folder, deadline.READ, deadline.WRITE)


def admit_clock(properties):
    value = properties.get(STAMP)
    deadline.require(type(value) is bytes and re.fullmatch(rb'[1-9][0-9]{0,15}', value),
                     'actual owned worker start clock unavailable')
    started = int(value) / 1_000_000
    deadline.require(0 <= time.monotonic() - started < deadline.APP_BUDGET, 'not within the first owned worker window')
    return started


def verify(database, app, root, reviewers, query, unit):
    deadline.require(os.geteuid() != 0 and (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT'))
                     == ('true', 'github-hosted') and SCRATCH_DB.fullmatch(database), 'not a disposable hosted workbook')
    fixture = app.parent
    work = fixture.parent.parent
    suffix = database.removeprefix('otkrytie_ci_xlsx_')
    deadline.require(app.name == 'app' and app.resolve(strict=True) == app and fixture.name == 'pre-workbook'
                     and owned.private_gateway_directory(fixture) == fixture
                     and fixture.parent.name == 'period-lifecycle' and work.parent == Path('/opt')
                     and re.fullmatch(r'otkrytie-v2-ci\.[A-Za-z0-9]{6}', work.name)
                     and Path.cwd() == work / 'app' and unit == f'otkrytie-pre-xlsx-ci-{suffix}-server.service',
                     'outside the registered private workbook runtime')

    def host():
        raw = native.run(['sudo', 'systemctl', 'show', '--property=' + ','.join(
            name.decode('ascii') for name in sorted(PROPS)), unit], timeout=12)
        props = native.unit_properties(raw, PROPS)
        scope = {k: v for k, v in props.items() if k != STAMP}
        deadline.require(owned.admitted_unit(scope, app, os.geteuid(), pwd.getpwuid(os.geteuid()).pw_name)
                         and [line.split()[3] for line in native.listener(APP)] == [b'127.0.0.1:13003']
                         and not any(native.listener(port) for port in (13000, 13002, 13004, 13005, TLS))
                         and native.query('postgres', f"SELECT DISTINCT usename FROM pg_stat_activity WHERE "
                                                      f"datname='{database}' AND backend_type='client backend'")
                         == database.encode('ascii'), 'service attestation, loopback, profile scope or database differs')
        return props, admit_clock(props)

    before, started = host()
    # Separate fresh authority; the prior .67 sidecar is already confirmed
    # stopped. Nothing after this hook archives or republishes this database.
    with transport.gateway(fixture / 'review-deadline', Path('/usr/sbin/nginx'), config=gateway_config) as opener:
        deadline.exercise(deadline.Wire(opener), query, database, root, reviewers, started)
    after, _ = host()
    deadline.require(before == after, 'stock worker restarted or changed before deadline teardown')
    print('PROC-01/DOC-01: same private worker verified; owned TLS sidecar stopped; database is not archived', flush=True)
