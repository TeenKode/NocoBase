BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '20s';
SET LOCAL lock_timeout = '3s';

SELECT current_database() = :'snapshot'
   AND current_setting('server_version_num')::integer BETWEEN 170000 AND 179999
   AND current_setting('server_encoding') = 'UTF8'
   AND current_setting('transaction_read_only') = 'on'
   AND current_setting('transaction_isolation') = 'repeatable read'
   AND NOT EXISTS (SELECT FROM pg_stat_activity
                   WHERE datname = current_database() AND pid <> pg_backend_pid()
                     AND backend_type IS DISTINCT FROM 'autovacuum worker')
   AND (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname IN (
            'schoolAcademicYears', 'schoolClasses', 'schoolEnrollments', 'schoolPeople'
        )) = 4
   AS admitted
\gset

\if :admitted
WITH parameters AS (
    SELECT :'class_id'::bigint AS class_id, :'year_id'::bigint AS year_id,
           :'first_date'::date AS first_date, :'second_date'::date AS second_date
), endpoints AS (
    SELECT 1 AS side, first_date AS day FROM parameters
    UNION ALL SELECT 2, second_date FROM parameters
), academic_year AS (
    SELECT y."startsOn" AS starts_on, y."endsBefore" AS ends_before
    FROM ONLY public."schoolAcademicYears" y JOIN parameters p ON y.id = p.year_id
    WHERE isfinite(y."startsOn") AND isfinite(y."endsBefore") AND p.first_date < p.second_date
      AND y."startsOn" <= p.first_date AND p.second_date < y."endsBefore"
), candidate_records AS (
    SELECT c.id AS resolved_class_id, e."personId" AS person_id,
           e."startsOn" AS starts_on, e."endsBefore" AS ends_before
    FROM ONLY public."schoolEnrollments" e
    CROSS JOIN parameters p
    LEFT JOIN ONLY public."schoolClasses" c ON c.id = e."classGroupId"
    -- Ignore positively identified other classes even for the same pupil.
    -- A missing/dangling class is not identifiable as outside the selection.
    WHERE c.id = p.class_id OR c.id IS NULL
), classified AS (
    SELECT d.side, r.resolved_class_id, r.person_id,
           CASE
             WHEN isfinite(r.starts_on) AND isfinite(r.ends_before)
                    AND r.starts_on >= r.ends_before THEN 'invalid'
             WHEN (isfinite(r.starts_on) AND r.starts_on > d.day)
                    OR (isfinite(r.ends_before) AND r.ends_before <= d.day) THEN 'inactive'
             WHEN isfinite(r.starts_on) AND isfinite(r.ends_before) THEN 'active'
             ELSE 'unknown'
           END AS timing
    FROM candidate_records r CROSS JOIN endpoints d
), selected_at_endpoint AS (
    SELECT side, person_id FROM classified WHERE resolved_class_id IS NOT NULL AND timing = 'active'
), blockers AS (
    SELECT 'unverified_academic_year' AS code WHERE NOT EXISTS (SELECT FROM academic_year)
    UNION ALL SELECT 'class_not_in_academic_year' WHERE NOT EXISTS (
        SELECT FROM ONLY public."schoolClasses" c JOIN parameters p ON c.id = p.class_id AND c."yearId" = p.year_id
    )
    UNION ALL SELECT 'missing_selected_class_history' WHERE NOT EXISTS (
        SELECT FROM candidate_records r
        JOIN ONLY public."schoolPeople" person ON person.id = r.person_id
        CROSS JOIN academic_year y
        WHERE r.resolved_class_id IS NOT NULL AND isfinite(r.starts_on) AND isfinite(r.ends_before)
          AND r.starts_on < r.ends_before AND r.starts_on < y.ends_before AND y.starts_on < r.ends_before
    )
    UNION ALL SELECT 'unresolved_enrollment_class' WHERE EXISTS (
        SELECT FROM classified WHERE resolved_class_id IS NULL AND timing <> 'inactive'
    )
    UNION ALL SELECT 'incomplete_enrollment_period' WHERE EXISTS (
        SELECT FROM classified WHERE resolved_class_id IS NOT NULL AND timing IN ('invalid', 'unknown')
    )
    UNION ALL SELECT 'unresolved_enrollment_person' WHERE EXISTS (
        SELECT FROM selected_at_endpoint s LEFT JOIN ONLY public."schoolPeople" person ON person.id = s.person_id
        WHERE person.id IS NULL
    )
    UNION ALL SELECT 'ambiguous_selected_class_enrollment' WHERE EXISTS (
        SELECT FROM selected_at_endpoint WHERE person_id IS NOT NULL GROUP BY side, person_id HAVING count(*) > 1
    )
), endpoint_sets AS (
    SELECT bool_or(side = 1) AS at_first, bool_or(side = 2) AS at_second
    FROM selected_at_endpoint GROUP BY person_id
)
SELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN
    jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
ELSE
    (SELECT jsonb_build_object('metrics', jsonb_build_object(
        'first', count(*) FILTER (WHERE at_first),
        'second', count(*) FILTER (WHERE at_second),
        'both', count(*) FILTER (WHERE at_first AND at_second),
        'onlyFirst', count(*) FILTER (WHERE at_first AND NOT at_second),
        'onlySecond', count(*) FILTER (WHERE at_second AND NOT at_first)
    )) FROM endpoint_sets)
END;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
