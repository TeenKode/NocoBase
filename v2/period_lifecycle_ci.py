"""CI-only lifecycle of native PostgreSQL period checks across NocoBase upgrade."""
import os
from pathlib import Path
import re
import subprocess
import sys

from domain_period_inventory import PERIOD_TABLES
from period_migration_ci import CATALOG, check_catalog, table_snapshot
from school_period_migration import migration_sql

SOURCE_DB = 'otkrytie_v2_ci'
TARGET_DB = 'otkrytie_v2_period_lifecycle'
BAD_UPDATE = '''SET ROLE otkrytie_v2_ci;
UPDATE public."schoolEnrollments" SET "endsBefore"="startsOn" WHERE title='Первый период';'''


def verify_lifecycle(pg, upgrade):
    """Caller pins pg and upgrade to the disposable database/runtime clone."""
    before = table_snapshot(pg)
    check_catalog(pg(CATALOG), ())
    pg(migration_sql(ci_role=True))
    installed = pg(CATALOG)
    check_catalog(installed, PERIOD_TABLES)
    upgrade()
    if pg(CATALOG) != installed or table_snapshot(pg) != before:
        raise ValueError('Native upgrade changed school constraints or dated facts')
    pg(BAD_UPDATE, expected=('23514', 'ck_school_period'))
    if table_snapshot(pg) != before:
        raise ValueError('Post-upgrade invalid mutation changed records')
    pg(migration_sql(ci_role=True))
    if pg(CATALOG) != installed or table_snapshot(pg) != before:
        raise ValueError('Post-upgrade repeat migration changed evidence')
    print('CORE/EDU/HR/SOC: native upgrade preserved period constraints, OIDs and dated records')


def pg(database, sql, *, expected=None):
    if database not in (SOURCE_DB, TARGET_DB):
        raise ValueError('Unexpected lifecycle fixture database')
    if database == SOURCE_DB and (not sql.startswith('SELECT ') or expected is not None):
        raise ValueError('Source lifecycle fixture is read-only')
    result = subprocess.run(['sudo', '-u', 'postgres', 'psql', '-XqAt', '-v', 'ON_ERROR_STOP=1',
                             '-v', 'VERBOSITY=verbose', '-d', database, '-c', sql],
                            capture_output=True, timeout=150)
    if expected is None:
        if result.returncode:
            raise RuntimeError('Lifecycle fixture SQL failed')
    else:
        state, constraint = expected
        if (not result.returncode or not re.search(rb'ERROR:\s+' + state.encode() + rb':', result.stderr)
                or ('"' + constraint + '"').encode() not in result.stderr):
            raise ValueError('Expected precise post-upgrade constraint rejection')
    return result.stdout.strip()


def runtime_for_lifecycle(raw, clone_runtime):
    result = clone_runtime(raw)
    old = 'DB_DATABASE=otkrytie_v2_cf_plugin\n'
    if result.count(old) != 1 or 'APP_PORT=13002\n' not in result:
        raise ValueError('Unexpected native clone runtime contract')
    return result.replace(old, 'DB_DATABASE=' + TARGET_DB + '\n', 1)


def main(work):
    if (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT')) != ('true', 'github-hosted') or os.geteuid() == 0:
        raise ValueError('Disposable non-root GitHub runner only')
    # Import only in the actual hosted fixture; reuse the verified offline CLI.
    import plugin_activation_ci as native
    work = Path(work).resolve(strict=True)
    if work.parent != Path('/opt') or not work.name.startswith('otkrytie-v2-ci.') or Path.cwd() != work / 'app':
        raise ValueError('Unexpected disposable work directory')
    if (Path(os.environ['APP_ENV_PATH']) != work / 'runtime.env'
            or Path(os.environ['STORAGE_PATH']) != work / 'storage'):
        raise ValueError('Unexpected disposable runtime')
    for port in (13000, 13002):
        if native.run(['ss', '-H', '-ltn', f'sport = :{port}'], capture=True).strip():
            raise ValueError('Source and clone listeners must be stopped')
    before = table_snapshot(lambda sql: pg(SOURCE_DB, sql))
    source_core = native.fingerprint(SOURCE_DB)
    root = work / 'period-lifecycle'
    root.mkdir(mode=0o700)
    (root / 'home').mkdir(mode=0o700)
    for name in ('app', 'storage'):
        native.run(['cp', '-a', '--reflink=auto', str(work / name), str(root / name)], timeout=180)
        native.assert_contained_links(root / name)
    with (root / 'runtime.env').open('x') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(runtime_for_lifecycle((work / 'runtime.env').read_text(), native.clone_runtime))
    native.run(['sudo', '-u', 'postgres', 'createdb', '-T', SOURCE_DB, '-O', SOURCE_DB, TARGET_DB])
    try:
        target = lambda sql, expected=None: pg(TARGET_DB, sql, expected=expected)
        if table_snapshot(target) != before:
            raise ValueError('Lifecycle clone data differs')
        contract = [(root / 'app' / name).read_bytes() for name in ('package.json', 'yarn.lock')]
        verify_lifecycle(target, lambda: native.cli(root, 'upgrade', '--skip-code-update'))
        if [(root / 'app' / name).read_bytes() for name in ('package.json', 'yarn.lock')] != contract:
            raise ValueError('Native upgrade changed dependency contract')
        if native.run(['ss', '-H', '-ltn', 'sport = :13002'], capture=True).strip():
            raise ValueError('Native upgrade left a clone listener')
        if table_snapshot(lambda sql: pg(SOURCE_DB, sql)) != before or native.fingerprint(SOURCE_DB) != source_core:
            raise ValueError('Lifecycle experiment changed source data')
    finally:
        native.run(['sudo', '-u', 'postgres', 'dropdb', TARGET_DB])


if __name__ == '__main__':
    main(sys.argv[1])
