"""Native PostgreSQL school CHECK migrations for the signed offline admission.

The caller must connect to the intended isolated database as its schema owner.
CI may switch to the fixed synthetic role. No user-supplied SQL identifiers.
"""
from domain_period_inventory import PERIOD, PERIOD_TABLES


def migration_sql(*, ci_role=False, verify_only=False):
    if type(ci_role) is not bool or type(verify_only) is not bool:
        raise ValueError('Invalid period migration mode')
    tables = ', '.join("'" + name + "'" for name in sorted(PERIOD_TABLES))
    role = 'SET LOCAL ROLE otkrytie_v2_ci;\n' if ci_role else ''
    lock = 'ACCESS SHARE' if verify_only else 'ACCESS EXCLUSIVE'
    missing = '''RAISE EXCEPTION 'Missing required constraint "ck_school_period" on %', table_name;''' if verify_only else """EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT ck_school_period %s',
                           table_name, reference_definition);
            SELECT contype, convalidated, pg_get_constraintdef(oid, false)
              INTO STRICT actual_type, actual_validated, actual_definition
              FROM pg_constraint WHERE conrelid=table_oid AND conname='ck_school_period';"""
    return f'''BEGIN;
SET LOCAL lock_timeout = '10s';
SET LOCAL statement_timeout = '120s';
SET LOCAL search_path = pg_catalog, pg_temp;
{role}CREATE TEMP TABLE otkrytie_period_check_ref (
    "startsOn" date, "endsBefore" date,
    CONSTRAINT ck_school_period {PERIOD}
) ON COMMIT DROP;
DO $period_migration$
DECLARE
    table_name text;
    table_oid oid;
    reference_definition text;
    actual_type "char";
    actual_validated boolean;
    actual_definition text;
BEGIN
    SELECT pg_get_constraintdef(oid, false) INTO STRICT reference_definition
      FROM pg_constraint
     WHERE conrelid='pg_temp.otkrytie_period_check_ref'::regclass
       AND conname='ck_school_period';
    FOREACH table_name IN ARRAY ARRAY[{tables}]::text[] LOOP
        EXECUTE format('LOCK TABLE public.%I IN {lock} MODE', table_name);
        SELECT c.oid INTO STRICT table_oid
          FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='public' AND c.relname=table_name AND c.relkind='r';
        IF (SELECT count(*) FROM pg_attribute
             WHERE attrelid=table_oid AND attnum>0 AND NOT attisdropped
               AND attname IN ('startsOn','endsBefore')
               AND atttypid='pg_catalog.date'::regtype) <> 2 THEN
            RAISE EXCEPTION 'Unexpected school period column types: %', table_name;
        END IF;
        SELECT contype, convalidated, pg_get_constraintdef(oid, false)
          INTO actual_type, actual_validated, actual_definition
          FROM pg_constraint WHERE conrelid=table_oid AND conname='ck_school_period';
        IF NOT FOUND THEN
            {missing}
        END IF;
        IF actual_type IS DISTINCT FROM 'c' OR actual_validated IS DISTINCT FROM true
           OR actual_definition IS DISTINCT FROM reference_definition THEN
            RAISE EXCEPTION 'Unknown or unvalidated constraint "ck_school_period" on %', table_name;
        END IF;
    END LOOP;
END;
$period_migration$;
COMMIT;
'''


# A separate, additive migration. Keep migration_sql() above byte-compatible
# with 0.1.28–31 so the old schema can be rehearsed independently.
def school_checks_sql(*, ci_role=False, verify_only=False):
    periods = migration_sql(ci_role=ci_role, verify_only=verify_only)
    end = 'COMMIT;\n'
    if periods.count(end) != 1 or not periods.endswith(end):
        raise ValueError('Unexpected school migration transaction')
    lock = 'ACCESS SHARE' if verify_only else 'ACCESS EXCLUSIVE'
    missing = """RAISE EXCEPTION 'Missing required constraint "ck_school_distinct_people" on %', spec.relation_name;""" if verify_only else """
            EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT ck_school_distinct_people %s',
                           spec.relation_name, reference_definition);"""
    return periods[:-len(end)] + f'''CREATE TEMP TABLE otkrytie_people_check_ref (
    "personId" bigint, "relatedPersonId" bigint, "representativeId" bigint,
    CONSTRAINT ck_relation_ref CHECK ("personId" <> "relatedPersonId"),
    CONSTRAINT ck_representation_ref CHECK ("personId" <> "representativeId")
) ON COMMIT DROP;
DO $distinct_people_migration$
DECLARE
    spec record;
    table_oid oid;
    reference_definition text;
BEGIN
    FOR spec IN SELECT * FROM (VALUES
        ('schoolPersonRelations', 'relatedPersonId', 'ck_relation_ref'),
        ('schoolRepresentationPeriods', 'representativeId', 'ck_representation_ref')
    ) AS relations(relation_name, related_column, reference_name) LOOP
        EXECUTE format('LOCK TABLE public.%I IN {lock} MODE', spec.relation_name);
        SELECT c.oid INTO STRICT table_oid
          FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='public' AND c.relname=spec.relation_name AND c.relkind='r'
           AND c.relowner=current_user::regrole;
        IF (SELECT count(*) FROM pg_attribute
             WHERE attrelid=table_oid AND attnum>0 AND NOT attisdropped
               AND attname IN ('personId',spec.related_column)
               AND atttypid='pg_catalog.int8'::regtype) <> 2 THEN
            RAISE EXCEPTION 'Unexpected person link column types: %', spec.relation_name;
        END IF;
        SELECT pg_get_constraintdef(oid, false) INTO STRICT reference_definition
          FROM pg_constraint
         WHERE conrelid='pg_temp.otkrytie_people_check_ref'::regclass AND conname=spec.reference_name;
        IF NOT EXISTS (SELECT FROM pg_constraint
                        WHERE conrelid=table_oid AND conname='ck_school_distinct_people') THEN
            {missing}
        END IF;
        IF NOT EXISTS (SELECT FROM pg_constraint
                        WHERE conrelid=table_oid AND conname='ck_school_distinct_people'
                          AND contype='c' AND convalidated AND conislocal AND coninhcount=0
                          AND pg_get_constraintdef(oid, false)=reference_definition) THEN
            RAISE EXCEPTION 'Unknown or unvalidated constraint "ck_school_distinct_people" on %', spec.relation_name;
        END IF;
    END LOOP;
END;
$distinct_people_migration$;
COMMIT;
'''
