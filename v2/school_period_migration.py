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


def _report_selection_block(*, verify_only):
    from domain_period_inventory import REPORT_PAIR, REPORT_REFS, REPORT_SELECTIONS

    lock = 'ACCESS SHARE' if verify_only else 'ACCESS EXCLUSIVE'
    parents = ',\n    '.join(f'public."{parent}"' for _, parent, _ in REPORT_REFS)
    specs = ',\n        '.join(f"('{column}', '{parent}', '{constraint}')" for column, parent, constraint in REPORT_REFS)
    missing = """RAISE EXCEPTION 'Missing required report foreign key: %', spec.constraint_name;""" if verify_only else """
            EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY (%I)
                            REFERENCES public.%I (id) ON DELETE RESTRICT',
                           selection_name, spec.constraint_name, spec.source_column, spec.target_table);"""
    missing_pair = f"RAISE EXCEPTION 'Missing required report pair constraint: {REPORT_PAIR}';" if verify_only else f'''
        ALTER TABLE public."{REPORT_SELECTIONS}" ADD CONSTRAINT {REPORT_PAIR}
            UNIQUE ("draftId", "formDefinitionId");'''
    return f'''LOCK TABLE {parents}, public."{REPORT_SELECTIONS}" IN {lock} MODE;
DO $report_selection_integrity$
DECLARE
    selection_name constant text := '{REPORT_SELECTIONS}';
    selected_table oid;
    target_oid oid;
    source_key smallint;
    draft_key smallint;
    definition_key smallint;
    target_key smallint;
    spec record;
BEGIN
    SELECT c.oid INTO STRICT selected_table FROM pg_class c
     WHERE c.relnamespace='public'::regnamespace AND c.relname=selection_name
       AND c.relkind='r' AND NOT c.relispartition AND c.relowner=current_user::regrole;
    FOR spec IN SELECT * FROM (VALUES
        {specs}
    ) AS links(source_column, target_table, constraint_name) LOOP
        SELECT c.oid INTO STRICT target_oid FROM pg_class c
         WHERE c.relnamespace='public'::regnamespace AND c.relname=spec.target_table
           AND c.relkind='r' AND NOT c.relispartition AND c.relowner=current_user::regrole;
        SELECT attnum INTO STRICT source_key FROM pg_attribute
         WHERE attrelid=selected_table AND attname=spec.source_column AND attnum>0
           AND atttypid='pg_catalog.int8'::regtype AND attnotnull AND NOT attisdropped;
        SELECT attnum INTO STRICT target_key FROM pg_attribute
         WHERE attrelid=target_oid AND attname='id' AND attnum>0
           AND atttypid='pg_catalog.int8'::regtype AND attnotnull AND NOT attisdropped;
        IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid=target_oid
                         AND contype='p' AND conkey=ARRAY[target_key] AND convalidated) THEN
            RAISE EXCEPTION 'Unexpected report target key: %', spec.target_table;
        END IF;
        IF spec.source_column='draftId' THEN
            draft_key := source_key;
        ELSE
            definition_key := source_key;
        END IF;
        IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid=selected_table
                            AND conname=spec.constraint_name) THEN
            {missing}
        END IF;
        IF NOT EXISTS (SELECT FROM pg_constraint
                         WHERE conrelid=selected_table AND conname=spec.constraint_name
                           AND contype='f' AND convalidated AND conislocal AND coninhcount=0
                           AND conparentid=0 AND NOT condeferrable AND NOT condeferred
                           AND confrelid=target_oid AND conkey=ARRAY[source_key] AND confkey=ARRAY[target_key]
                           AND confdeltype='r' AND confupdtype='a' AND confmatchtype='s') THEN
            RAISE EXCEPTION 'Unknown or unvalidated report foreign key: %', spec.constraint_name;
        END IF;
    END LOOP;
    -- Reject duplicated edges only; independent draft/version references
    -- do not establish which version was used, or a current selection.
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid=selected_table
                        AND conname='{REPORT_PAIR}') THEN
        {missing_pair}
    END IF;
    IF NOT EXISTS (SELECT FROM pg_constraint c JOIN pg_index i ON i.indexrelid=c.conindid
                     WHERE c.conrelid=selected_table AND c.conname='{REPORT_PAIR}'
                       AND c.contype='u' AND c.conkey=ARRAY[draft_key,definition_key]
                       AND c.convalidated AND c.conislocal AND c.coninhcount=0
                       AND c.conparentid=0 AND NOT c.condeferrable AND NOT c.condeferred
                       AND i.indrelid=selected_table AND i.indisvalid AND i.indisready AND i.indislive
                       AND i.indisunique AND i.indimmediate AND i.indnatts=2 AND i.indnkeyatts=2
                       AND i.indpred IS NULL AND i.indexprs IS NULL) THEN
        RAISE EXCEPTION 'Unknown or unvalidated report pair constraint: {REPORT_PAIR}';
    END IF;
END;
$report_selection_integrity$;
'''


def report_selection_sql(*, ci_role, verify_only):
    """The report fragment alone, used by the segregated native CI fixture."""
    if ci_role is not True or type(verify_only) is not bool:
        raise ValueError('Expected the explicit synthetic report role')
    return ("BEGIN;\nSET LOCAL lock_timeout = '10s';\nSET LOCAL statement_timeout = '120s';\n"
            "SET LOCAL search_path = pg_catalog, pg_temp;\nSET LOCAL ROLE otkrytie_v2_ci;\n"
            + _report_selection_block(verify_only=verify_only) + 'COMMIT;\n')


def school_integrity_sql(*, ci_role=False, verify_only=False):
    """Install all period, people and report guards in one offline transaction."""
    checks = school_checks_sql(ci_role=ci_role, verify_only=verify_only)
    end = 'COMMIT;\n'
    if checks.count(end) != 1 or not checks.endswith(end):
        raise ValueError('Unexpected school migration transaction')
    return checks[:-len(end)] + _report_selection_block(verify_only=verify_only) + end
