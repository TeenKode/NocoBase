"""CI-only PostgreSQL integrity experiment on a disposable school DB clone."""
import os
import re
import selectors
import signal
import subprocess
import time
import uuid
from pathlib import Path
from domain_period_inventory import PERIOD_TABLES, validate_inventory
import period_migration_ci
from school_period_migration import school_checks_sql

SOURCE = 'otkrytie_v2_ci'
TARGET_PATTERN = re.compile(r'otkrytie_constraints_[0-9a-f]{16}')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}
TABLES = PERIOD_TABLES
MIGRATION = '\n'.join([
    'BEGIN;', "SET LOCAL lock_timeout = '10s';", 'SET LOCAL ROLE otkrytie_v2_ci;',
    'CREATE EXTENSION IF NOT EXISTS btree_gist;',
    'ALTER TABLE public."schoolWorkloadFacts" ADD CONSTRAINT ck_school_workload_nonnegative CHECK (rate >= 0 AND "minutesPerWeek" >= 0);',
    'ALTER TABLE public."schoolPersonExternalIds" ADD CONSTRAINT ex_school_external_period EXCLUDE USING gist ("sourceId" WITH =, "externalId" WITH =, daterange("startsOn", "endsBefore", \'[)\') WITH &&) WHERE ("sourceId" IS NOT NULL AND "externalId" IS NOT NULL AND "startsOn" IS NOT NULL);',
    'COMMIT;',
])


def target_name(db):
    if not isinstance(db, str) or TARGET_PATTERN.fullmatch(db) is None:
        raise ValueError('Expected disposable constraint clone name')
    return db


def pg_command(db):
    return ['runuser', '-u', 'postgres', '--', 'psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=verbose', '-d', db]


def run_pg(db, sql, *, expected=None):
    target_name(db)
    result = subprocess.run(pg_command(db), env=ENV, input=sql.encode(), capture_output=True, timeout=45)
    if expected is None:
        if result.returncode:
            raise RuntimeError('Constraint fixture SQL failed')
    else:
        state, constraint = expected
        if result.returncode == 0 or not re.search(rb'ERROR:\s+' + state.encode() + rb':', result.stderr) or ('"' + constraint + '"').encode() not in result.stderr:
            raise ValueError('Expected precise PostgreSQL constraint rejection')
    return result.stdout.strip()


def admin(*args):
    return subprocess.run(['runuser', '-u', 'postgres', '--', *args], env=ENV, capture_output=True, check=True, timeout=180).stdout.strip()


def fingerprint():
    # Source is never mutated. It must be stopped for the clone operation.
    result = []
    for name in TABLES:
        sql = f'SELECT count(*),md5(coalesce(string_agg(md5(to_jsonb(t)::text),\'\' ORDER BY md5(to_jsonb(t)::text)),\'\')) FROM public."{name}" t'
        result.append(admin('psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-d', SOURCE, '-c', sql))
    return result


def external_insert(start, end, offset):
    if (start, end, offset) not in (('2027-09-01', '2027-10-01', 1), ('2028-01-01', '2028-02-01', 2), ('2028-01-15', '2028-03-01', 3), ('2026-10-01', '2026-11-01', 4)):
        raise ValueError('Unknown synthetic interval')
    # Clone the synthetic row using the same native columns, including audit
    # fields; change only its ID and interval. No external values in SQL.
    return f'''INSERT INTO public."schoolPersonExternalIds"
SELECT (jsonb_populate_record(NULL::public."schoolPersonExternalIds", to_jsonb(r) || jsonb_build_object(
'id', (SELECT max(id)+{offset} FROM public."schoolPersonExternalIds"),
'startsOn', '{start}', 'endsBefore', '{end}'))).*
FROM public."schoolPersonExternalIds" r
WHERE "externalId"='opaque-ci-id' AND "startsOn"=DATE '2026-09-01'
RETURNING 'INSERTED';'''


def write(proc, text):
    proc.stdin.write(text.encode())
    proc.stdin.flush()


def concurrent_overlap(db):
    target_name(db)
    first = subprocess.Popen(pg_command(db), env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    second = None
    try:
        write(first, 'SET ROLE otkrytie_v2_ci; BEGIN; ' + external_insert('2028-01-01', '2028-02-01', 2) + '\n')
        with selectors.DefaultSelector() as selector:
            selector.register(first.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=10) or first.stdout.readline().strip() != b'INSERTED':
                raise ValueError('First transaction did not insert its fixture')
        second = subprocess.Popen(pg_command(db), env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        write(second, "SET application_name='otkrytie_period_ci_second'; SET lock_timeout='15s'; SET ROLE otkrytie_v2_ci; " + external_insert('2028-01-15', '2028-03-01', 3) + '\n\\q\n')
        second.stdin.close()
        second.stdin = None
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            waiting = run_pg(db, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND application_name='otkrytie_period_ci_second' AND wait_event_type='Lock';")
            if waiting == b'1':
                break
            if second.poll() is not None:
                raise ValueError('Conflicting transaction exited before lock wait')
            time.sleep(0.2)
        else:
            raise ValueError('Concurrent lock wait not observed')
        write(first, 'COMMIT;\n\\q\n')
        first.stdin.close()
        first.stdin = None
        first.communicate(timeout=15)
        if first.returncode:
            raise ValueError('First transaction did not commit')
        _, err = second.communicate(timeout=20)
        if second.returncode == 0 or not re.search(rb'ERROR:\s+23P01:', err) or b'"ex_school_external_period"' not in err:
            raise ValueError('Concurrent overlap was not rejected by exact exclusion constraint')
        if run_pg(db, '''SELECT count(*) FROM public."schoolPersonExternalIds" WHERE "externalId"='opaque-ci-id' AND "startsOn" >= DATE '2028-01-01';''') != b'1':
            raise ValueError('Unexpected number of concurrent records')
    finally:
        for proc in (first, second):
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
            if proc is not None:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()


def verify_period_constraints(db):
    target_name(db)
    # Check the live catalog, including tables with no synthetic records.
    rows = run_pg(db, """SELECT t.relname FROM pg_constraint c
JOIN pg_class t ON t.oid=c.conrelid
JOIN pg_namespace n ON n.oid=t.relnamespace
WHERE n.nspname='public' AND c.conname='ck_school_period'
AND c.contype='c' AND c.convalidated ORDER BY t.relname;""").decode('ascii').splitlines()
    if rows != sorted(TABLES):
        raise ValueError('Missing, extra or unvalidated native period constraint')
    tested = []
    for name in TABLES:
        count = int(run_pg(db, f'SELECT count(*) FROM public."{name}";'))
        if count < 1:
            raise ValueError('Missing populated period fixture: ' + name)
        # All names come from the fixed audited inventory. Both dates are
        # specified, even if the existing synthetic record has unknown dates.
        for end in ('2028-01-01', '2027-12-31'):
            run_pg(db, f"""BEGIN; SET LOCAL ROLE otkrytie_v2_ci;
UPDATE public."{name}" SET "startsOn"=DATE '2028-01-01', "endsBefore"=DATE '{end}'
WHERE id=(SELECT id FROM public."{name}" ORDER BY id LIMIT 1);
ROLLBACK;""", expected=('23514', 'ck_school_period'))
        tested.append(name)
    print(f'CORE/EDU/HR/SOC/PRE/REPORT: {len(rows)} validated period constraints; '
          f'rejected equal/reversed dates on all {len(tested)} dated tables')


def verify_people_upgrade(run):
    """Upgrade an existing 21-CHECK clone; reject untrusted same-name DDL."""
    catalog = period_migration_ci.DOMAIN_CATALOG
    baseline = period_migration_ci.table_snapshot(run)
    old = run(catalog)
    period_migration_ci.check_catalog(old, PERIOD_TABLES)
    refusal = ('P0001', 'ck_school_distinct_people')
    apply = school_checks_sql(ci_role=True)
    verify = school_checks_sql(ci_role=True, verify_only=True)
    run(verify, expected=refusal)
    if run(catalog) != old:
        raise ValueError('Verify-only installed missing person checks')
    # The second table conflicts after the first would have been migrated.
    alter = 'SET ROLE otkrytie_v2_ci; ALTER TABLE public."schoolRepresentationPeriods" '
    run(alter + 'ADD CONSTRAINT ck_school_distinct_people CHECK (true);')
    conflict = run(catalog)
    run(apply, expected=refusal)
    if run(catalog) != conflict or period_migration_ci.table_snapshot(run) != baseline:
        raise ValueError('Conflicting person check left partial changes')
    run(alter + 'DROP CONSTRAINT ck_school_distinct_people;')
    if run(catalog) != old:
        raise ValueError('Legacy period checks changed')
    run(apply)
    installed = run(catalog)
    period_migration_ci.check_catalog(installed, period_migration_ci.DOMAIN_CHECKS)
    if not set(old.splitlines()).issubset(installed.splitlines()):
        raise ValueError('Person migration replaced legacy constraints')
    for sql in (verify, apply, verify):
        run(sql)
        if run(catalog) != installed or period_migration_ci.table_snapshot(run) != baseline:
            raise ValueError('Person migration changed data or CHECK identity')
    for sql in period_migration_ci.BAD_LINKS:
        run(sql, expected=('23514', 'ck_school_distinct_people'))
    if run(catalog) != installed or period_migration_ci.table_snapshot(run) != baseline:
        raise ValueError('Rejected self-link changed a record or constraint')
    print('CORE-02: existing period checks preserved; self-relationship and self-representation rejected')


def exercise():
    if os.geteuid() != 0 or (os.environ.get('GITHUB_ACTIONS'), os.environ.get('RUNNER_ENVIRONMENT')) != ('true', 'github-hosted'):
        raise ValueError('Disposable hosted runner only')
    validate_inventory(Path(__file__).with_name('school-model.py'))
    sessions = admin('psql', '-XqAt', '-d', 'postgres', '-c', "SELECT count(*) FROM pg_stat_activity WHERE datname='otkrytie_v2_ci'")
    if sessions != b'0':
        raise ValueError('Source fixture still has clients')
    before = fingerprint()
    db = target_name('otkrytie_constraints_' + uuid.uuid4().hex[:16])
    admin('createdb', '--template=' + SOURCE, '--owner=' + SOURCE, db)
    try:
        period_migration_ci.exercise(lambda sql, expected=None: run_pg(db, sql, expected=expected))
        verify_people_upgrade(lambda sql, expected=None: run_pg(db, sql, expected=expected))
        run_pg(db, MIGRATION)
        verify_period_constraints(db)
        run_pg(db, '''SET ROLE otkrytie_v2_ci; UPDATE public."schoolWorkloadFacts" SET rate=-1 WHERE title='Нагрузка 0,5 ставки';''', expected=('23514', 'ck_school_workload_nonnegative'))
        run_pg(db, 'SET ROLE otkrytie_v2_ci; ' + external_insert('2026-10-01', '2026-11-01', 4), expected=('23P01', 'ex_school_external_period'))
        if run_pg(db, 'SET ROLE otkrytie_v2_ci; ' + external_insert('2027-09-01', '2027-10-01', 1)) != b'INSERTED':
            raise ValueError('Adjacent interval was not admitted')
        concurrent_overlap(db)
        if fingerprint() != before:
            raise ValueError('Source school records changed')
    finally:
        admin('dropdb', db)
    print('CORE-02: PostgreSQL native check/exclusion constraints rejected invalid and concurrent overlapping intervals on isolated clone')


if __name__ == '__main__':
    exercise()
