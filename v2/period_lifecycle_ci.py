"""CI-only lifecycle of native PostgreSQL period checks across NocoBase upgrade."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from period_migration_ci import BAD_LINKS, DOMAIN_CATALOG as CATALOG, DOMAIN_CHECKS, check_catalog, table_snapshot
from school_period_migration import report_selection_sql, school_checks_sql, school_integrity_sql
import report_selection_ci as report_links
import period_model_reapply_ci as model_reapply

SOURCE_DB = 'otkrytie_v2_ci'
TARGET_DB = 'otkrytie_v2_period_lifecycle'
BAD_UPDATE = '''SET ROLE otkrytie_v2_ci;
UPDATE public."schoolEnrollments" SET "endsBefore"="startsOn" WHERE title='Первый период';'''


def verify_lifecycle(pg, upgrade, *, reapply=None):
    """Caller pins pg and upgrade to the disposable database/runtime clone."""
    before = table_snapshot(pg)
    check_catalog(pg(CATALOG), ())
    pg(school_checks_sql(ci_role=True))
    installed = pg(CATALOG)
    check_catalog(installed, DOMAIN_CHECKS)
    if reapply is not None:
        reapply()
        if pg(CATALOG) != installed or table_snapshot(pg) != before:
            raise ValueError('Native collection apply changed period evidence')
    upgrade()
    if pg(CATALOG) != installed or table_snapshot(pg) != before:
        raise ValueError('Native upgrade changed school constraints or dated facts')
    pg(BAD_UPDATE, expected=('23514', 'ck_school_period'))
    for sql in BAD_LINKS:
        pg(sql, expected=('23514', 'ck_school_distinct_people'))
    if table_snapshot(pg) != before:
        raise ValueError('Post-upgrade invalid mutation changed records')
    pg(school_checks_sql(ci_role=True))
    if pg(CATALOG) != installed or table_snapshot(pg) != before:
        raise ValueError('Post-upgrade repeat migration changed evidence')
    print('CORE/EDU/HR/SOC: native upgrade preserved period and person checks, OIDs and dated records')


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
    model = model_reapply.load_module('period_school_model', 'school-model.py')
    names = model_reapply.registry_names(model)
    source_school = model_reapply.snapshot(lambda sql: pg(SOURCE_DB, sql), names)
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
    with ExitStack() as cleanup:
        cleanup.callback(native.run, ['sudo', '-u', 'postgres', 'dropdb', TARGET_DB])
        target = lambda sql, expected=None: pg(TARGET_DB, sql, expected=expected)
        if table_snapshot(target) != before:
            raise ValueError('Lifecycle clone data differs')
        contract = [(root / 'app' / name).read_bytes() for name in ('package.json', 'yarn.lock')]
        if model_reapply.snapshot(target, names) != source_school:
            raise ValueError('Lifecycle clone school inventory differs')
        report_oid = report_links.verify_physical(target)
        report_rows = report_links.report_snapshot(target)

        def check_report():
            target(report_selection_sql(ci_role=True, verify_only=True))
            if target(report_links.CATALOG) != report_oid or report_links.report_snapshot(target) != report_rows:
                raise ValueError('Native lifecycle changed report FK identities or link/parent rows')

        def reapply():
            model_reapply.verify_reapply(target, lambda: model_reapply.reapply_on_clone(root, native, target, model),
                                        names=names, catalog_query=CATALOG, bad_update=BAD_UPDATE)
            check_report()

        def upgrade():
            native.cli(root, 'upgrade', '--skip-code-update')
            check_report()

        import api_key_rotation_runtime_ci
        # Prepare only the separate stopped, pre-upgrade clone here; no
        # process or keys. All older lifecycle/restore work remains below.
        key_plan = cleanup.enter_context(api_key_rotation_runtime_ci.prepare(root))
        verify_lifecycle(target, upgrade, reapply=reapply)
        target(school_integrity_sql(ci_role=True))
        check_report()
        report_links.verify_physical(target)
        print('REPORT: repeated admission and native modeling/upgrade preserved FK OIDs and report rows')
        if [(root / 'app' / name).read_bytes() for name in ('package.json', 'yarn.lock')] != contract:
            raise ValueError('Native upgrade changed dependency contract')
        if native.run(['ss', '-H', '-ltn', 'sport = :13002'], capture=True).strip():
            raise ValueError('Native upgrade left a clone listener')
        result = subprocess.run(
            ['sudo', '--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT', 'python3', '-B',
             str(Path(__file__).with_name('rehearse-backup-ci.py')), '--period-lifecycle', '--pre-workbook'],
            check=True, timeout=600, stdout=subprocess.PIPE)
        import pre_workbook_runtime_ci
        # Only the validated aggregate projection crosses into a separate
        # freshly initialized export runtime. Don't pipe or log receipt bytes.
        if not 0 < len(result.stdout) < 4096:
            raise ValueError('Missing bounded synthetic workbook proof')
        pre_workbook_runtime_ci.verify(root / 'app', json.loads(result.stdout.decode('utf-8')))
        if table_snapshot(lambda sql: pg(SOURCE_DB, sql)) != before or native.fingerprint(SOURCE_DB) != source_core:
            raise ValueError('Lifecycle experiment changed source data')
        if model_reapply.snapshot(lambda sql: pg(SOURCE_DB, sql), names) != source_school:
            raise ValueError('Lifecycle experiment changed source school records')
        # Run only after the last archive and its readbacks. The guard starts
        # its own quiet app on a second owned database; neither source is live.
        template_school = model_reapply.snapshot(target, names)
        api_key_rotation_runtime_ci.verify(root, names, key_plan)
        if (model_reapply.snapshot(target, names) != template_school
                or model_reapply.snapshot(lambda sql: pg(SOURCE_DB, sql), names) != source_school):
            raise ValueError('Disposable key rehearsal changed its stopped sources')


if __name__ == '__main__':
    main(sys.argv[1])
