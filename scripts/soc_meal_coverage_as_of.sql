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
            'departments', 'schoolPeople', 'schoolMealKinds', 'schoolMealCoveragePeriods'
        )) = 4
   AS admitted
\gset

\if :admitted
WITH parameters AS (
    SELECT :'department_id'::bigint AS department_id, :'observed_on'::date AS day
), candidates AS (
    SELECT d.id AS department_id, person.id AS person_id, kind.id AS meal_kind_id,
           r."startsOn" AS starts_on, r."endsBefore" AS ends_before
    FROM ONLY public."schoolMealCoveragePeriods" r CROSS JOIN parameters p
    LEFT JOIN ONLY public.departments d ON d.id = r."departmentId"
    LEFT JOIN ONLY public."schoolPeople" person ON person.id = r."personId"
    LEFT JOIN ONLY public."schoolMealKinds" kind ON kind.id = r."mealKindId"
    -- Exclude positively identified other departments. A missing or dangling
    -- department cannot be assumed outside the requested one.
    WHERE d.id = p.department_id OR d.id IS NULL
), timing AS (
    SELECT r.department_id, r.person_id, r.meal_kind_id,
           CASE
             WHEN isfinite(starts_on) AND isfinite(ends_before) AND starts_on >= ends_before THEN 'invalid'
             WHEN (isfinite(starts_on) AND starts_on > p.day)
                    OR (isfinite(ends_before) AND ends_before <= p.day) THEN 'inactive'
             WHEN isfinite(starts_on) AND isfinite(ends_before) THEN 'active'
             ELSE 'unknown'
           END AS state
    FROM candidates r CROSS JOIN parameters p
), relevant AS (
    SELECT department_id, person_id, meal_kind_id, state FROM timing WHERE state <> 'inactive'
), blockers AS (
    SELECT 'unknown_department' AS code WHERE NOT EXISTS (
        SELECT FROM ONLY public.departments d JOIN parameters p ON d.id = p.department_id
    )
    UNION ALL SELECT 'missing_recorded_coverage_history' WHERE NOT EXISTS (
        SELECT FROM candidates r CROSS JOIN parameters p
        WHERE r.department_id IS NOT NULL AND r.person_id IS NOT NULL AND r.meal_kind_id IS NOT NULL
          AND isfinite(starts_on) AND isfinite(ends_before) AND starts_on < ends_before AND starts_on <= p.day
    )
    UNION ALL SELECT 'unresolved_coverage_department' WHERE EXISTS (
        SELECT FROM relevant WHERE department_id IS NULL
    )
    UNION ALL SELECT 'incomplete_coverage_period' WHERE EXISTS (
        SELECT FROM relevant WHERE department_id IS NOT NULL AND state IN ('invalid', 'unknown')
    )
    UNION ALL SELECT 'unresolved_coverage_person' WHERE EXISTS (
        SELECT FROM relevant WHERE department_id IS NOT NULL AND person_id IS NULL
    )
    UNION ALL SELECT 'unresolved_coverage_kind' WHERE EXISTS (
        SELECT FROM relevant WHERE department_id IS NOT NULL AND meal_kind_id IS NULL
    )
)
SELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN
    jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
ELSE
    (SELECT jsonb_build_object('metrics', jsonb_build_object(
        'activeMealCoverageRecords', count(*), 'distinctPeopleWithRecordedCoverage', count(DISTINCT person_id)
    )) FROM relevant WHERE department_id IS NOT NULL AND state = 'active'
                       AND person_id IS NOT NULL AND meal_kind_id IS NOT NULL)
END;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
