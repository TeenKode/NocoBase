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
            'schoolAcademicYears', 'schoolClasses', 'schoolEnrollments', 'schoolPeople',
            'schoolEducationArrangements', 'schoolEducationFormKinds'
        )) = 6
   AS admitted
\gset

\if :admitted
WITH parameters AS (
    SELECT :'class_id'::bigint AS class_id, :'year_id'::bigint AS year_id, :'observed_on'::date AS day
), academic_year AS (
    SELECT y."startsOn" AS starts_on, y."endsBefore" AS ends_before
    FROM ONLY public."schoolAcademicYears" y JOIN parameters p ON y.id = p.year_id
    WHERE isfinite(y."startsOn") AND isfinite(y."endsBefore")
      AND y."startsOn" <= p.day AND p.day < y."endsBefore"
), enrollment_candidates AS (
    SELECT e.id AS enrollment_id, c.id AS resolved_class_id, person.id AS person_id,
           e."startsOn" AS starts_on, e."endsBefore" AS ends_before
    FROM ONLY public."schoolEnrollments" e CROSS JOIN parameters p
    LEFT JOIN ONLY public."schoolClasses" c ON c.id = e."classGroupId"
    LEFT JOIN ONLY public."schoolPeople" person ON person.id = e."personId"
    WHERE c.id = p.class_id OR c.id IS NULL
), enrollment_timing AS (
    SELECT e.enrollment_id, e.resolved_class_id, e.person_id, e.starts_on, e.ends_before,
           CASE
             WHEN isfinite(e.starts_on) AND isfinite(e.ends_before) AND e.starts_on >= e.ends_before THEN 'invalid'
             WHEN (isfinite(e.starts_on) AND e.starts_on > p.day)
                    OR (isfinite(e.ends_before) AND e.ends_before <= p.day) THEN 'inactive'
             WHEN isfinite(e.starts_on) AND isfinite(e.ends_before) THEN 'active'
             ELSE 'unknown'
           END AS timing
    FROM enrollment_candidates e CROSS JOIN parameters p
), active_enrollments AS (
    SELECT enrollment_id, person_id, starts_on, ends_before
    FROM enrollment_timing WHERE resolved_class_id IS NOT NULL AND timing = 'active'
), form_timing AS (
    SELECT f."enrollmentId" AS enrollment_id, f."formKindId" AS kind_id,
           f."startsOn" AS starts_on, f."endsBefore" AS ends_before,
           CASE
             WHEN isfinite(f."startsOn") AND isfinite(f."endsBefore") AND f."startsOn" >= f."endsBefore" THEN 'invalid'
             WHEN (isfinite(f."startsOn") AND f."startsOn" > p.day)
                    OR (isfinite(f."endsBefore") AND f."endsBefore" <= p.day) THEN 'inactive'
             WHEN isfinite(f."startsOn") AND isfinite(f."endsBefore") THEN 'active'
             ELSE 'unknown'
           END AS timing
    FROM ONLY public."schoolEducationArrangements" f CROSS JOIN parameters p
), relevant_forms AS (
    SELECT enrollment_id, kind_id, starts_on, ends_before, timing FROM form_timing WHERE timing <> 'inactive'
), scoped_form_evidence AS (
    -- Use only the exact active enrollment, never a previous enrollment
    -- of the same person or an enrollment in a different class.
    SELECT e.enrollment_id, CASE
        WHEN f.timing = 'active' AND e.starts_on <= f.starts_on AND f.ends_before <= e.ends_before
        THEN kind.id
    END AS confirmed_kind_id
    FROM active_enrollments e JOIN relevant_forms f ON f.enrollment_id = e.enrollment_id
    LEFT JOIN ONLY public."schoolEducationFormKinds" kind ON kind.id = f.kind_id
), form_evidence_summary AS (
    SELECT enrollment_id, count(DISTINCT confirmed_kind_id) AS known_kinds,
           bool_or(confirmed_kind_id IS NULL) AS has_unresolved
    FROM scoped_form_evidence GROUP BY enrollment_id
), readiness AS (
    SELECT CASE
        WHEN f.has_unresolved THEN 'unresolved'
        WHEN f.known_kinds > 1 THEN 'multiple'
        WHEN f.known_kinds = 1 THEN 'one'
        ELSE 'none'
    END AS status
    FROM active_enrollments e LEFT JOIN form_evidence_summary f ON f.enrollment_id = e.enrollment_id
), blockers AS (
    SELECT 'unverified_academic_year' AS code WHERE NOT EXISTS (SELECT FROM academic_year)
    UNION ALL SELECT 'class_not_in_academic_year' WHERE NOT EXISTS (
        SELECT FROM ONLY public."schoolClasses" c JOIN parameters p ON c.id = p.class_id AND c."yearId" = p.year_id
    )
    UNION ALL SELECT 'missing_selected_class_history' WHERE NOT EXISTS (
        SELECT FROM enrollment_candidates e CROSS JOIN academic_year y CROSS JOIN parameters p
        WHERE e.resolved_class_id IS NOT NULL AND e.person_id IS NOT NULL
          AND isfinite(e.starts_on) AND isfinite(e.ends_before) AND e.starts_on < e.ends_before
          AND e.starts_on < y.ends_before AND y.starts_on < e.ends_before AND e.starts_on <= p.day
    )
    UNION ALL SELECT 'unresolved_enrollment_class' WHERE EXISTS (
        SELECT FROM enrollment_timing WHERE resolved_class_id IS NULL AND timing <> 'inactive'
    )
    UNION ALL SELECT 'incomplete_enrollment_period' WHERE EXISTS (
        SELECT FROM enrollment_timing WHERE resolved_class_id IS NOT NULL AND timing IN ('invalid', 'unknown')
    )
    UNION ALL SELECT 'unresolved_enrollment_person' WHERE EXISTS (
        SELECT FROM active_enrollments WHERE person_id IS NULL
    )
    UNION ALL SELECT 'ambiguous_selected_class_enrollment' WHERE EXISTS (
        SELECT FROM active_enrollments WHERE person_id IS NOT NULL GROUP BY person_id HAVING count(*) > 1
    )
    UNION ALL SELECT 'unresolved_arrangement_enrollment' WHERE EXISTS (
        -- Check the actual enrollment table. A known inactive/outside
        -- parent isn't missing just because it isn't in active_enrollments.
        SELECT FROM relevant_forms f LEFT JOIN ONLY public."schoolEnrollments" e ON e.id = f.enrollment_id
        WHERE e.id IS NULL
    )
)
SELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN
    jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
ELSE
    (SELECT jsonb_build_object('metrics', jsonb_build_object(
        'activeEnrolledPeople', count(*),
        'withOneConfirmedFormKind', count(*) FILTER (WHERE status = 'one'),
        'withNoCurrentRecordedForm', count(*) FILTER (WHERE status = 'none'),
        'withMultipleConfirmedFormKinds', count(*) FILTER (WHERE status = 'multiple'),
        'withUnresolvedFormFacts', count(*) FILTER (WHERE status = 'unresolved')
    )) FROM readiness)
END;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
