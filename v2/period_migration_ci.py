"""Test clean apply, conflict rollback and exact repeat on a disposable clone."""
from domain_period_inventory import PEOPLE_LINKS, PERIOD_TABLES
from school_period_migration import migration_sql

CONFLICT_TABLE = sorted(PERIOD_TABLES)[-1]
CATALOG = """SELECT c.oid,t.relname,c.convalidated,pg_get_constraintdef(c.oid,false)
FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid
JOIN pg_namespace n ON n.oid=t.relnamespace
WHERE n.nspname='public' AND c.conname='ck_school_period'
ORDER BY t.relname;"""
BAD_LINKS = tuple(
    f'BEGIN; SET LOCAL ROLE otkrytie_v2_ci; UPDATE public."{table}" SET "{other}"="personId" '
    'WHERE "personId" IS NOT NULL; ROLLBACK;' for table, other in PEOPLE_LINKS
)
DOMAIN_CHECKS = (*PERIOD_TABLES, *(name + '.ck_school_distinct_people' for name, _ in PEOPLE_LINKS))
DOMAIN_CATALOG = """SELECT c.oid, CASE WHEN c.conname='ck_school_period' THEN t.relname::text
       ELSE t.relname || '.' || c.conname END, c.convalidated, pg_get_constraintdef(c.oid,false)
FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid
JOIN pg_namespace n ON n.oid=t.relnamespace
WHERE n.nspname='public' AND c.conname IN ('ck_school_period', 'ck_school_distinct_people')
ORDER BY t.relname,c.conname;"""
RECORD = '''SELECT "startsOn","endsBefore" FROM public."schoolEnrollments" WHERE title='Первый период';'''
ROLE = 'SET ROLE otkrytie_v2_ci; '


def table_snapshot(run):
    result = {}
    for table in PERIOD_TABLES:
        result[table] = run(f'''SELECT count(*),md5(coalesce(string_agg(md5(to_jsonb(t)::text),'' ORDER BY md5(to_jsonb(t)::text)),'')) FROM public."{table}" t;''')
    return result


def check_catalog(raw, expected):
    if not isinstance(raw, bytes):
        raise ValueError('Missing period catalog evidence')
    seen = set()
    for row in raw.decode('ascii').splitlines():
        fields = row.split('|', 3)
        if (len(fields) != 4 or not fields[0].isdigit() or int(fields[0]) <= 0
                or fields[1] in seen or fields[2] != 't' or not fields[3].startswith('CHECK ')):
            raise ValueError('Malformed period catalog evidence')
        seen.add(fields[1])
    if seen != set(expected):
        raise ValueError('Unexpected period catalog inventory')


def exercise(run):
    """Caller pins run to the isolated clone and supports precise SQL errors."""
    baseline = table_snapshot(run)
    check_catalog(run(CATALOG), ())
    run(migration_sql(ci_role=True, verify_only=True), expected=('P0001', 'ck_school_period'))
    if run(CATALOG) != b'' or table_snapshot(run) != baseline:
        raise ValueError('Verify-only on missing constraints changed the clone')
    # Late conflict ensures all earlier DDL is rolled back with the exception.
    run(ROLE + f'ALTER TABLE public."{CONFLICT_TABLE}" ADD CONSTRAINT ck_school_period CHECK (true);')
    conflict = run(CATALOG)
    check_catalog(conflict, (CONFLICT_TABLE,))
    run(migration_sql(ci_role=True), expected=('P0001', 'ck_school_period'))
    if run(CATALOG) != conflict or table_snapshot(run) != baseline:
        raise ValueError('Conflicting migration changed the clone')
    # Remove only the explicitly created synthetic constraint.
    run(ROLE + f'ALTER TABLE public."{CONFLICT_TABLE}" DROP CONSTRAINT ck_school_period;')
    check_catalog(run(CATALOG), ())
    if run(RECORD) != b'2026-09-01|2027-01-11':
        raise ValueError('Expected synthetic enrollment interval')
    run(ROLE + '''UPDATE public."schoolEnrollments" SET "endsBefore"="startsOn" WHERE title='Первый период';''')
    if run(RECORD) != b'2026-09-01|2026-09-01':
        raise ValueError('Expected intentionally invalid enrollment')
    invalid = table_snapshot(run)
    run(migration_sql(ci_role=True), expected=('23514', 'ck_school_period'))
    check_catalog(run(CATALOG), ())
    if table_snapshot(run) != invalid:
        raise ValueError('Migration silently repaired or removed invalid records')
    run(ROLE + '''UPDATE public."schoolEnrollments" SET "endsBefore"=DATE '2027-01-11' WHERE title='Первый период';''')
    if table_snapshot(run) != baseline:
        raise ValueError('Synthetic enrollment not restored')
    run(migration_sql(ci_role=True))
    installed = run(CATALOG)
    check_catalog(installed, PERIOD_TABLES)
    run(migration_sql(ci_role=True, verify_only=True))
    if run(CATALOG) != installed or table_snapshot(run) != baseline:
        raise ValueError('Verify-only changed installed constraint identity or records')
    run(migration_sql(ci_role=True))
    if run(CATALOG) != installed or table_snapshot(run) != baseline:
        raise ValueError('Repeat migration changed constraint identity or records')
    print(f'CORE/EDU/HR/SOC: native idempotent period migration; conflict/invalid-data rollback and {len(PERIOD_TABLES)} unchanged constraint identities')
