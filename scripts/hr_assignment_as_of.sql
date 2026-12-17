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
            'departments', 'schoolAssignments', 'schoolEmploymentPeriods', 'schoolPeople', 'schoolPositions'
        )) = 5
   AS admitted
\gset

\if :admitted
WITH parameters AS (
    SELECT :'department_id'::bigint AS department_id, :'observed_on'::date AS day
), candidates AS (
    SELECT d.id AS department_id, person.id AS person_id, post.id AS position_id,
           e.id AS employment_id, employed.id AS employment_person_id,
           a."startsOn" AS assignment_start, a."endsBefore" AS assignment_end,
           e."startsOn" AS employment_start, e."endsBefore" AS employment_end
    FROM ONLY public."schoolAssignments" a CROSS JOIN parameters p
    LEFT JOIN ONLY public.departments d ON d.id = a."departmentId"
    LEFT JOIN ONLY public."schoolPeople" person ON person.id = a."personId"
    LEFT JOIN ONLY public."schoolPositions" post ON post.id = a."positionId"
    LEFT JOIN ONLY public."schoolEmploymentPeriods" e ON e.id = a."employmentPeriodId"
    LEFT JOIN ONLY public."schoolPeople" employed ON employed.id = e."personId"
    -- Only a known matching department is in scope; an unresolved
    -- department may be relevant and must be checked, never mapped.
    WHERE d.id = p.department_id OR d.id IS NULL
), timing AS (
    SELECT r.*,
           CASE
             WHEN isfinite(assignment_start) AND isfinite(assignment_end)
                    AND assignment_start >= assignment_end THEN 'invalid'
             WHEN (isfinite(assignment_start) AND assignment_start > p.day)
                    OR (isfinite(assignment_end) AND assignment_end <= p.day) THEN 'inactive'
             WHEN isfinite(assignment_start) AND isfinite(assignment_end) THEN 'active'
             ELSE 'unknown'
           END AS assignment_state,
           CASE
             WHEN isfinite(employment_start) AND isfinite(employment_end)
                    AND employment_start >= employment_end THEN 'invalid'
             WHEN (isfinite(employment_start) AND employment_start > p.day)
                    OR (isfinite(employment_end) AND employment_end <= p.day) THEN 'inactive'
             WHEN isfinite(employment_start) AND isfinite(employment_end) THEN 'active'
             ELSE 'unknown'
           END AS employment_state
    FROM candidates r CROSS JOIN parameters p
), active_assignments AS (
    SELECT * FROM timing WHERE department_id IS NOT NULL AND assignment_state = 'active'
), blockers AS (
    SELECT 'unknown_department' AS code WHERE NOT EXISTS (
        SELECT FROM ONLY public.departments d JOIN parameters p ON d.id = p.department_id
    )
    UNION ALL SELECT 'missing_joined_assignment_history' WHERE NOT EXISTS (
        SELECT FROM candidates r CROSS JOIN parameters p
        WHERE r.department_id IS NOT NULL AND r.position_id IS NOT NULL AND r.person_id IS NOT NULL
          AND r.employment_id IS NOT NULL AND r.employment_person_id = r.person_id
          AND isfinite(assignment_start) AND isfinite(assignment_end)
          AND isfinite(employment_start) AND isfinite(employment_end)
          AND greatest(assignment_start, employment_start) < least(assignment_end, employment_end)
          AND greatest(assignment_start, employment_start) <= p.day
    )
    UNION ALL SELECT 'unresolved_assignment_department' WHERE EXISTS (
        SELECT FROM timing WHERE department_id IS NULL AND assignment_state <> 'inactive'
    )
    UNION ALL SELECT 'incomplete_assignment_period' WHERE EXISTS (
        SELECT FROM timing WHERE department_id IS NOT NULL AND assignment_state IN ('invalid', 'unknown')
    )
    UNION ALL SELECT 'unresolved_assignment_person' WHERE EXISTS (
        SELECT FROM active_assignments WHERE person_id IS NULL
    )
    UNION ALL SELECT 'unresolved_assignment_position' WHERE EXISTS (
        SELECT FROM active_assignments WHERE position_id IS NULL
    )
    UNION ALL SELECT 'unresolved_linked_employment' WHERE EXISTS (
        SELECT FROM active_assignments WHERE employment_id IS NULL
    )
    UNION ALL SELECT 'unresolved_employment_person' WHERE EXISTS (
        SELECT FROM active_assignments WHERE employment_id IS NOT NULL AND employment_person_id IS NULL
    )
    UNION ALL SELECT 'employment_person_mismatch' WHERE EXISTS (
        SELECT FROM active_assignments WHERE person_id IS NOT NULL AND employment_person_id IS NOT NULL
          AND employment_person_id IS DISTINCT FROM person_id
    )
    UNION ALL SELECT 'incomplete_employment_period' WHERE EXISTS (
        SELECT FROM active_assignments WHERE employment_id IS NOT NULL AND employment_state IN ('invalid', 'unknown')
    )
    UNION ALL SELECT 'inactive_linked_employment' WHERE EXISTS (
        SELECT FROM active_assignments WHERE employment_id IS NOT NULL AND employment_state = 'inactive'
    )
)
SELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN
    jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
ELSE
    (SELECT jsonb_build_object('metrics', jsonb_build_object(
        'activeAssignmentRecords', count(*), 'distinctAssignedPeople', count(DISTINCT person_id)
    )) FROM active_assignments)
END;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
