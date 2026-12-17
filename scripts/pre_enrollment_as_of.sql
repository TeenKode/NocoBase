BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '20s';
SET LOCAL lock_timeout = '3s';

-- Admission before reading any school table. The operator must already have
-- verified the restore; the database name alone is not a provenance claim.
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
            'schoolAcademicYears', 'schoolReportingScopes', 'departments', 'schoolScopeDepartments',
            'schoolScopeSites', 'schoolPreschoolGroups', 'schoolPeople', 'schoolPreschoolEnrollments'
        )) = 8
   AS admitted
\gset

\if :admitted
WITH parameters AS (
    SELECT :'scope_id'::bigint AS scope_id, :'year_id'::bigint AS year_id, :'observed_on'::date AS observed_on
), academic_year AS (
    SELECT y."startsOn" AS starts_on, y."endsBefore" AS ends_before
    FROM public."schoolAcademicYears" y JOIN parameters p ON y.id = p.year_id
    WHERE isfinite(y."startsOn") AND isfinite(y."endsBefore")
      AND y."startsOn" <= p.observed_on AND p.observed_on < y."endsBefore"
), projected_periods AS (
    SELECT 'department' AS kind, s."departmentId" AS subject_id, NULL::bigint AS group_id,
           s."startsOn" AS starts_on, s."endsBefore" AS ends_before
    FROM parameters p
    JOIN public."schoolScopeDepartments" s ON s."scopeId" = p.scope_id
    UNION ALL
    SELECT 'site', s."siteId", NULL::bigint, s."startsOn", s."endsBefore"
    FROM parameters p
    JOIN public."schoolScopeSites" s ON s."scopeId" = p.scope_id
    UNION ALL
    SELECT 'enrollment', e."personId", e."groupId", e."startsOn", e."endsBefore"
    FROM public."schoolPreschoolEnrollments" e
), classified_periods AS (
    SELECT r.kind, r.subject_id, r.group_id,
           CASE
             WHEN isfinite(r.starts_on) AND isfinite(r.ends_before)
                    AND r.starts_on >= r.ends_before THEN 'invalid'
             WHEN (isfinite(r.starts_on) AND r.starts_on > p.observed_on)
                    OR (isfinite(r.ends_before) AND r.ends_before <= p.observed_on) THEN 'inactive'
             WHEN isfinite(r.starts_on) AND isfinite(r.ends_before) THEN 'active'
             ELSE 'unknown'
           END AS timing
    FROM projected_periods r CROSS JOIN parameters p
), department_links AS (
    SELECT r.timing, d.id
    FROM classified_periods r
    LEFT JOIN public.departments d ON d.id = r.subject_id
    WHERE r.kind = 'department' AND r.timing <> 'inactive'
), scope_departments AS (
    SELECT DISTINCT id FROM department_links WHERE timing = 'active' AND id IS NOT NULL
), group_attributions AS (
    SELECT g.id, sd.id AS department_id,
           CASE
             WHEN y.id <> p.year_id OR (d.id IS NOT NULL AND sd.id IS NULL) THEN 'outside'
             WHEN y.id = p.year_id AND sd.id IS NOT NULL THEN 'inside'
             ELSE 'unknown'
           END AS attribution
    FROM public."schoolPreschoolGroups" g CROSS JOIN parameters p
    LEFT JOIN public."schoolAcademicYears" y ON y.id = g."yearId"
    LEFT JOIN public.departments d ON d.id = g."departmentId"
    LEFT JOIN scope_departments sd ON sd.id = d.id
), supported_histories AS (
    SELECT DISTINCT r.group_id
    FROM projected_periods r
    JOIN group_attributions g ON g.id = r.group_id AND g.attribution = 'inside'
    JOIN public."schoolPeople" person ON person.id = r.subject_id
    CROSS JOIN academic_year y
    WHERE r.kind = 'enrollment' AND isfinite(r.starts_on) AND isfinite(r.ends_before)
      AND r.starts_on < r.ends_before
      AND r.starts_on < y.ends_before AND y.starts_on < r.ends_before
), enrollment_candidates AS (
    SELECT r.subject_id AS person_id, r.group_id, r.timing, coalesce(g.attribution, 'unknown') AS attribution
    FROM classified_periods r
    LEFT JOIN group_attributions g ON g.id = r.group_id
    WHERE r.kind = 'enrollment' AND r.timing <> 'inactive'
), active_enrollments AS (
    SELECT e.person_id, e.group_id FROM enrollment_candidates e
    WHERE e.timing = 'active' AND e.attribution = 'inside'
), blockers AS (
    SELECT 'unknown_scope' AS code WHERE NOT EXISTS (
        SELECT FROM public."schoolReportingScopes" s JOIN parameters p ON s.id = p.scope_id
    )
    UNION ALL SELECT 'unverified_academic_year' WHERE NOT EXISTS (
        SELECT FROM academic_year
    )
    UNION ALL SELECT 'site_perimeter_not_supported' WHERE EXISTS (
        SELECT FROM classified_periods WHERE kind = 'site' AND timing <> 'inactive'
    )
    UNION ALL SELECT 'incomplete_department_perimeter' WHERE EXISTS (
        SELECT FROM department_links WHERE timing <> 'active' OR id IS NULL
    )
    UNION ALL SELECT 'overlapping_department_links' WHERE EXISTS (
        SELECT FROM department_links WHERE timing = 'active' AND id IS NOT NULL GROUP BY id HAVING count(*) > 1
    )
    UNION ALL SELECT 'no_active_departments' WHERE NOT EXISTS (SELECT FROM scope_departments)
    UNION ALL SELECT 'no_known_scoped_groups' WHERE NOT EXISTS (
        SELECT FROM group_attributions WHERE attribution = 'inside'
    )
    UNION ALL SELECT 'unresolved_group_attribution' WHERE EXISTS (
        SELECT FROM group_attributions WHERE attribution = 'unknown'
    )
    UNION ALL SELECT 'missing_scoped_department_groups' WHERE EXISTS (
        SELECT FROM scope_departments d WHERE NOT EXISTS (
            SELECT FROM group_attributions g WHERE g.attribution = 'inside' AND g.department_id = d.id
        )
    )
    UNION ALL SELECT 'missing_scoped_group_history' WHERE EXISTS (
        SELECT FROM group_attributions g WHERE g.attribution = 'inside'
          AND NOT EXISTS (SELECT FROM supported_histories h WHERE h.group_id = g.id)
    )
    UNION ALL SELECT 'unresolved_enrollment_group' WHERE EXISTS (
        SELECT FROM enrollment_candidates WHERE attribution = 'unknown'
    )
    UNION ALL SELECT 'incomplete_enrollment_period' WHERE EXISTS (
        SELECT FROM enrollment_candidates WHERE attribution = 'inside' AND timing <> 'active'
    )
    UNION ALL SELECT 'unresolved_enrollment_person' WHERE EXISTS (
        SELECT FROM active_enrollments e LEFT JOIN public."schoolPeople" p ON p.id = e.person_id WHERE p.id IS NULL
    )
    UNION ALL SELECT 'ambiguous_enrollment' WHERE EXISTS (
        -- A confirmed scoped child with another possibly active row (even
        -- outside the perimeter) cannot be placed unambiguously on this date.
        SELECT FROM enrollment_candidates e
        WHERE e.person_id IN (SELECT person_id FROM active_enrollments)
        GROUP BY e.person_id HAVING count(*) > 1
    )
)
SELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN
    jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
ELSE
    (SELECT jsonb_build_object('metrics', jsonb_build_object(
        'activeEnrollmentPeriods', count(*),
        'distinctEnrolledPeople', count(DISTINCT person_id),
        'groupsWithActiveEnrollments', count(DISTINCT group_id),
        'activeDepartments', (SELECT count(*) FROM scope_departments),
        'scopedGroups', (SELECT count(*) FROM group_attributions WHERE attribution = 'inside'),
        'scopedGroupsWithDatedHistory', (SELECT count(*) FROM supported_histories)
    )) FROM active_enrollments)
END;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
