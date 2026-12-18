BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '20s';
SET LOCAL lock_timeout = '3s';

-- The operator must independently verify the restore. Refuse a partial
-- projection, unexpected storage or drift of these native columns.
WITH native_tables AS (
    SELECT c.oid, c.relname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_database d ON d.datname = current_database() AND d.datdba = c.relowner
    JOIN pg_am a ON a.oid = c.relam AND a.amname = 'heap'
    WHERE n.nspname = 'public' AND c.relname IN ('schoolPeople', 'schoolRepresentationPeriods')
      AND c.relkind = 'r' AND c.relpersistence = 'p'
      AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT EXISTS (SELECT FROM pg_inherits h WHERE h.inhparent = c.oid OR h.inhrelid = c.oid)
), expected(table_name, column_name, data_type, typmod, primary_key) AS (
    VALUES
        ('schoolPeople', 'id', 'pg_catalog.int8'::regtype, -1, true),
        ('schoolRepresentationPeriods', 'id', 'pg_catalog.int8'::regtype, -1, true),
        ('schoolRepresentationPeriods', 'personId', 'pg_catalog.int8'::regtype, -1, false),
        ('schoolRepresentationPeriods', 'representativeId', 'pg_catalog.int8'::regtype, -1, false),
        ('schoolRepresentationPeriods', 'startsOn', 'pg_catalog.date'::regtype, -1, false),
        ('schoolRepresentationPeriods', 'endsBefore', 'pg_catalog.date'::regtype, -1, false),
        ('schoolRepresentationPeriods', 'basisReference', 'pg_catalog.varchar'::regtype, 259, false)
), observed AS (
    SELECT a.attnum
    FROM expected e
    JOIN native_tables t ON t.relname = e.table_name
    JOIN pg_attribute a ON a.attrelid = t.oid AND a.attname = e.column_name
    WHERE a.attnum > 0 AND NOT a.attisdropped AND a.atttypid = e.data_type AND a.atttypmod = e.typmod
      AND a.attnotnull = e.primary_key
      AND (NOT e.primary_key OR EXISTS (
          SELECT FROM pg_constraint p WHERE p.conrelid = t.oid AND p.contype = 'p'
            AND p.convalidated AND p.conkey = ARRAY[a.attnum]
      ))
)
SELECT current_database() = :'snapshot'
   AND current_setting('server_version_num')::integer BETWEEN 170000 AND 179999
   AND current_setting('server_encoding') = 'UTF8'
   AND current_setting('transaction_read_only') = 'on'
   AND current_setting('transaction_isolation') = 'repeatable read'
   AND NOT EXISTS (SELECT FROM pg_stat_activity
                   WHERE datname = current_database() AND pid <> pg_backend_pid()
                     AND backend_type IS DISTINCT FROM 'autovacuum worker')
   AND (SELECT count(*) FROM native_tables) = 2
   AND (SELECT count(*) FROM observed) = (SELECT count(*) FROM expected)
   AS admitted
\gset

\if :admitted
SELECT EXISTS (SELECT FROM ONLY public."schoolPeople" WHERE id = :'person_id'::bigint) AS person_known
\gset
\if :person_known
WITH parameters AS (
    SELECT :'person_id'::bigint AS person_id, :'observed_on'::date AS day, :'max_periods'::integer AS max_rows
), candidates AS MATERIALIZED (
    -- Do not infer attribution from names, reverse links or legacy relations.
    -- Only the boolean presence of a non-space basis passes into the query.
    SELECT r."representativeId" AS representative_id, r."startsOn" AS starts_on, r."endsBefore" AS ends_before,
           coalesce(octet_length(translate(r."basisReference",
               U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000',
               '')) > 0, false) AS has_basis
    FROM ONLY public."schoolRepresentationPeriods" r CROSS JOIN parameters p
    WHERE r."personId" = p.person_id
    LIMIT (:'max_periods'::integer + 1)
), capacity AS (SELECT count(*) AS rows FROM candidates), classified AS (
    SELECT r.*,
           CASE
               WHEN (r.starts_on IS NOT NULL AND NOT isfinite(r.starts_on))
                 OR (r.ends_before IS NOT NULL AND NOT isfinite(r.ends_before))
                 OR r.starts_on >= r.ends_before THEN 'invalid'
               WHEN r.starts_on > p.day OR r.ends_before <= p.day THEN 'outside'
               WHEN r.starts_on IS NULL OR r.ends_before IS NULL THEN 'incomplete'
               ELSE 'active'
           END AS timing,
           coalesce(r.representative_id > 0 AND r.representative_id <> p.person_id AND EXISTS (
               SELECT FROM ONLY public."schoolPeople" representative WHERE representative.id = r.representative_id
           ), false) AS representative_known
    FROM candidates r CROSS JOIN parameters p CROSS JOIN capacity c
    WHERE c.rows <= p.max_rows
), blockers AS (
    SELECT 'representation_inventory_limit' AS code
        FROM capacity c CROSS JOIN parameters p WHERE c.rows > p.max_rows
    UNION ALL SELECT 'invalid_representation_period' WHERE EXISTS (SELECT FROM classified WHERE timing = 'invalid')
    UNION ALL SELECT 'incomplete_representation_period' WHERE EXISTS (SELECT FROM classified WHERE timing = 'incomplete')
    UNION ALL SELECT 'unresolved_representative' WHERE EXISTS (
        SELECT FROM classified WHERE timing = 'active' AND NOT representative_known
    )
    UNION ALL SELECT 'missing_basis_reference' WHERE EXISTS (
        SELECT FROM classified WHERE timing = 'active' AND NOT has_basis
    )
), evidence AS (
    SELECT count(*) FILTER (WHERE timing = 'active' AND representative_known AND has_basis) AS periods,
           count(DISTINCT representative_id) FILTER (WHERE timing = 'active' AND representative_known AND has_basis)
               AS representatives,
           count(*) FILTER (WHERE timing IN ('active', 'outside') AND representative_known AND has_basis
                               AND starts_on <= p.day AND ends_before IS NOT NULL) AS witnessed
    FROM classified CROSS JOIN parameters p
)
SELECT CASE
    WHEN EXISTS (SELECT FROM blockers) THEN
        jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
    WHEN witnessed = 0 THEN
        jsonb_build_object('blockers', jsonb_build_array('no_recorded_representation_history'))
    ELSE jsonb_build_object('metrics', jsonb_build_object('qualifiedPeriods', periods,
                                                         'distinctRepresentatives', representatives))
END FROM evidence;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('unknown_person'));
\endif
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
