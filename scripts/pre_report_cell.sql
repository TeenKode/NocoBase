-- Fixed fragment: only after the pinned PRE admission, inside its transaction.
-- This is not a standalone query. The PRE body consumes scope_id below.
WITH expected(table_name, column_name, data_type, typmod, not_null) AS (
    VALUES
        ('schoolReportDraftFormLinks', 'id', 'int8'::regtype, -1, true),
        ('schoolReportDraftFormLinks', 'draftId', 'int8'::regtype, -1, true),
        ('schoolReportDraftFormLinks', 'formDefinitionId', 'int8'::regtype, -1, true),
        ('schoolReportDrafts', 'id', 'int8'::regtype, -1, true),
        ('schoolReportDrafts', 'scopeId', 'int8'::regtype, -1, false),
        ('schoolReportDrafts', 'periodId', 'int8'::regtype, -1, false),
        ('schoolReportFormVersions', 'id', 'int8'::regtype, -1, true),
        ('schoolReportFormVersions', 'formCode', 'varchar'::regtype, 259, true),
        ('schoolReportFormVersions', 'formVersion', 'varchar'::regtype, 259, true),
        ('schoolReportFormVersions', 'catalogSha256', 'varchar'::regtype, 259, false),
        ('schoolReportPeriods', 'id', 'int8'::regtype, -1, true),
        ('schoolReportPeriods', 'startsOn', 'date'::regtype, -1, false),
        ('schoolReportPeriods', 'endsBefore', 'date'::regtype, -1, false),
        ('schoolAcademicYears', 'id', 'int8'::regtype, -1, true),
        ('schoolAcademicYears', 'startsOn', 'date'::regtype, -1, false),
        ('schoolAcademicYears', 'endsBefore', 'date'::regtype, -1, false),
        ('schoolReportingScopes', 'id', 'int8'::regtype, -1, true),
        ('departments', 'id', 'int8'::regtype, -1, true),
        ('schoolScopeDepartments', 'scopeId', 'int8'::regtype, -1, false),
        ('schoolScopeDepartments', 'departmentId', 'int8'::regtype, -1, false),
        ('schoolScopeDepartments', 'startsOn', 'date'::regtype, -1, false),
        ('schoolScopeDepartments', 'endsBefore', 'date'::regtype, -1, false),
        ('schoolScopeSites', 'scopeId', 'int8'::regtype, -1, false),
        ('schoolScopeSites', 'siteId', 'int8'::regtype, -1, false),
        ('schoolScopeSites', 'startsOn', 'date'::regtype, -1, false),
        ('schoolScopeSites', 'endsBefore', 'date'::regtype, -1, false),
        ('schoolPreschoolGroups', 'id', 'int8'::regtype, -1, true),
        ('schoolPreschoolGroups', 'yearId', 'int8'::regtype, -1, false),
        ('schoolPreschoolGroups', 'departmentId', 'int8'::regtype, -1, false),
        ('schoolPeople', 'id', 'int8'::regtype, -1, true),
        ('schoolPreschoolEnrollments', 'personId', 'int8'::regtype, -1, false),
        ('schoolPreschoolEnrollments', 'groupId', 'int8'::regtype, -1, false),
        ('schoolPreschoolEnrollments', 'startsOn', 'date'::regtype, -1, false),
        ('schoolPreschoolEnrollments', 'endsBefore', 'date'::regtype, -1, false)
), native_tables AS (
    SELECT c.oid, c.relname
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_database d ON d.datname = current_database() AND d.datdba = c.relowner
    JOIN pg_am a ON a.oid = c.relam AND a.amname = 'heap'
    WHERE n.nspname = 'public' AND c.relname IN (SELECT table_name FROM expected)
      AND c.relkind = 'r' AND c.relpersistence = 'p'
      AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
      AND NOT EXISTS (SELECT FROM pg_inherits h WHERE h.inhparent = c.oid OR h.inhrelid = c.oid)
), observed AS (
    SELECT a.attnum
    FROM expected e
    JOIN native_tables t ON t.relname = e.table_name
    JOIN pg_attribute a ON a.attrelid = t.oid AND a.attname = e.column_name
    WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
      AND a.atttypid = e.data_type AND a.atttypmod = e.typmod AND a.attnotnull = e.not_null
      AND (e.column_name <> 'id' OR EXISTS (
          SELECT FROM pg_constraint p WHERE p.conrelid = t.oid AND p.contype = 'p'
            AND p.convalidated AND p.conkey = ARRAY[a.attnum]
      ))
)
SELECT (SELECT count(*) FROM native_tables) = (SELECT count(DISTINCT table_name) FROM expected)
   AND (SELECT count(*) FROM observed) = (SELECT count(*) FROM expected)
   AS cell_native_shape
\gset

\if :cell_native_shape
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\quit
\endif

WITH requested AS (
    SELECT :'draft_id'::bigint AS draft_id, :'form_definition_id'::bigint AS version_id,
           :'year_id'::bigint AS year_id, :'observed_on'::date AS day
), exact_pair AS MATERIALIZED (
    SELECT 1 FROM ONLY public."schoolReportDraftFormLinks" l CROSS JOIN requested r
    WHERE l."draftId" = r.draft_id AND l."formDefinitionId" = r.version_id
    LIMIT 2
), sizes AS (SELECT count(*) AS links FROM exact_pair), binding AS (
    SELECT CASE
        WHEN z.links = 0 THEN 'report_pair_not_linked'
        WHEN z.links <> 1 THEN 'report_pair_ambiguous'
        WHEN d.id IS NULL OR v.id IS NULL THEN 'report_link_target_missing'
        WHEN NOT coalesce(v."formCode" COLLATE "C" = :'form_code'
                       AND v."formVersion" COLLATE "C" = :'form_version'
                       AND v."catalogSha256" COLLATE "C" = :'catalog_sha256', false)
            THEN 'report_version_mismatch'
        WHEN s.id IS NULL THEN 'report_scope_unverified'
        WHEN NOT coalesce(isfinite(p."startsOn") AND isfinite(p."endsBefore")
                       AND p."startsOn" < p."endsBefore", false)
            THEN 'report_period_unverified'
        WHEN NOT (p."startsOn" <= r.day AND r.day < p."endsBefore")
            THEN 'outside_report_period'
        WHEN NOT coalesce(isfinite(y."startsOn") AND isfinite(y."endsBefore")
                       AND y."startsOn" <= r.day AND r.day < y."endsBefore", false)
            THEN 'unverified_academic_year'
        END AS blocker,
        s.id AS scope_id
    FROM requested r CROSS JOIN sizes z
    LEFT JOIN ONLY public."schoolReportDrafts" d ON d.id = r.draft_id AND z.links = 1
    LEFT JOIN ONLY public."schoolReportFormVersions" v ON v.id = r.version_id AND z.links = 1
    LEFT JOIN ONLY public."schoolReportingScopes" s ON s.id = d."scopeId" AND s.id > 0
    LEFT JOIN ONLY public."schoolReportPeriods" p ON p.id = d."periodId" AND p.id > 0
    LEFT JOIN ONLY public."schoolAcademicYears" y ON y.id = r.year_id
)
SELECT blocker IS NULL AS cell_admitted, coalesce(blocker, '') AS cell_blocker,
       coalesce(scope_id::text, '') AS scope_id
FROM binding
\gset

\if :cell_admitted
\else
SELECT jsonb_build_object('blockers', jsonb_build_array(:'cell_blocker'));
\quit
\endif
