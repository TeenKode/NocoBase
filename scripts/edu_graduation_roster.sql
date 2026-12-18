BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '20s';
SET LOCAL lock_timeout = '3s';

-- Independently verified restore required. Read only the projected native shape;
-- a missing relation, inherited data, RLS or a non-native type is not an empty slice.
WITH expected(table_name, column_name, data_type, primary_key) AS (
    VALUES ('schoolPeople', 'id', 'int8'::regtype, true),
           ('schoolEducationPrograms', 'id', 'int8'::regtype, true),
           ('schoolGraduationResults', 'id', 'int8'::regtype, true),
           ('schoolGraduationResults', 'personId', 'int8'::regtype, false),
           ('schoolGraduationResults', 'programId', 'int8'::regtype, false),
           ('schoolGraduationResults', 'graduatedOn', 'date'::regtype, false)
), native_tables AS (
    SELECT c.oid, c.relname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_database d ON d.datname = current_database() AND d.datdba = c.relowner
    JOIN pg_am a ON a.oid = c.relam AND a.amname = 'heap'
    WHERE n.nspname = 'public' AND c.relname IN (SELECT table_name FROM expected)
      AND c.relkind = 'r' AND c.relpersistence = 'p'
      AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT EXISTS (SELECT FROM pg_inherits i WHERE i.inhparent = c.oid OR i.inhrelid = c.oid)
), observed AS (
    SELECT a.attnum
    FROM expected e
    JOIN native_tables t ON t.relname = e.table_name
    JOIN pg_attribute a ON a.attrelid = t.oid AND a.attname = e.column_name
    WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
      AND a.atttypid = e.data_type AND a.atttypmod = -1 AND a.attnotnull = e.primary_key
      AND (NOT e.primary_key OR EXISTS (
          SELECT FROM pg_constraint pk WHERE pk.conrelid = t.oid AND pk.contype = 'p'
            AND pk.convalidated AND pk.conkey = ARRAY[a.attnum]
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
   AND (SELECT count(*) FROM native_tables) = 3
   AND (SELECT count(*) FROM observed) = (SELECT count(*) FROM expected)
   AS admitted
\gset

\if :admitted
SELECT EXISTS (SELECT FROM ONLY public."schoolEducationPrograms" WHERE id = :'program_id'::bigint) AS program_known
\gset
\if :program_known
WITH parameters AS (
    SELECT :'program_id'::bigint AS program_id, :'graduated_on'::date AS day
), expected_people AS MATERIALIZED (
    SELECT id FROM unnest(:'roster_ids'::bigint[]) AS roster(id)
), candidates AS MATERIALIZED (
    SELECT r."personId" AS person_id, known.id AS program_id, r."graduatedOn" AS day
    FROM ONLY public."schoolGraduationResults" r CROSS JOIN parameters p
    LEFT JOIN ONLY public."schoolEducationPrograms" known ON known.id = r."programId" AND known.id > 0
    -- Exclude first when either dimension alone proves it is outside.
    -- Missing/nonfinite dates and unresolved programs are not false by default.
    WHERE (known.id <> p.program_id) IS NOT TRUE
      AND (isfinite(r."graduatedOn") AND r."graduatedOn" <> p.day) IS NOT TRUE
    LIMIT (:'max_candidates'::integer + 1)
), capacity AS (SELECT count(*) AS rows FROM candidates), classified AS (
    SELECT r.*,
           (r.program_id = p.program_id AND isfinite(r.day) AND r.day = p.day) IS TRUE AS exact_slice
    FROM candidates r CROSS JOIN parameters p CROSS JOIN capacity c
    WHERE c.rows <= :'max_candidates'::integer
), slice AS MATERIALIZED (
    SELECT r.person_id, person.id AS confirmed
    FROM classified r
    LEFT JOIN ONLY public."schoolPeople" person ON person.id = r.person_id AND person.id > 0
    WHERE r.exact_slice
), blockers AS (
    SELECT 'graduation_candidate_limit' AS code FROM capacity WHERE rows > :'max_candidates'::integer
    UNION ALL SELECT 'unresolved_graduation_program' WHERE EXISTS (
        SELECT FROM classified WHERE program_id IS NULL
    )
    UNION ALL SELECT 'unverified_graduation_date' WHERE EXISTS (
        SELECT FROM classified WHERE day IS NULL OR NOT isfinite(day)
    )
    UNION ALL SELECT 'unresolved_graduation_person' WHERE EXISTS (
        SELECT FROM slice WHERE confirmed IS NULL
    )
    UNION ALL SELECT 'duplicate_graduation_person' WHERE EXISTS (
        SELECT FROM slice WHERE confirmed IS NOT NULL GROUP BY confirmed HAVING count(*) > 1
    )
    UNION ALL SELECT 'unknown_roster_person' WHERE EXISTS (
        SELECT FROM expected_people r WHERE NOT EXISTS (
            SELECT FROM ONLY public."schoolPeople" person WHERE person.id = r.id AND person.id > 0
        )
    )
)
SELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN
    jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
ELSE
    jsonb_build_object('metrics', jsonb_build_object(
        'matched', (SELECT count(*) FROM expected_people e JOIN slice s ON s.confirmed = e.id),
        'missing', (SELECT count(*) FROM expected_people e WHERE NOT EXISTS (
            SELECT FROM slice s WHERE s.confirmed = e.id)),
        'unexpected', (SELECT count(*) FROM slice s WHERE NOT EXISTS (
            SELECT FROM expected_people e WHERE e.id = s.confirmed)),
        'observedCount', (SELECT count(*) FROM slice)
    ))
END;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('unknown_program'));
\endif
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif
COMMIT;
