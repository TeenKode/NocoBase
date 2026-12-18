-- Fixed extension of the pinned .40 HR query, not a standalone statement.
WITH expected(table_name, column_name, data_type, typmod, is_key) AS (
    VALUES
        ('departments', 'id', 'int8'::regtype, -1, true),
        ('schoolPeople', 'id', 'int8'::regtype, -1, true),
        ('schoolPositions', 'id', 'int8'::regtype, -1, true),
        ('schoolAssignments', 'id', 'int8'::regtype, -1, true),
        ('schoolAssignments', 'personId', 'int8'::regtype, -1, false),
        ('schoolAssignments', 'positionId', 'int8'::regtype, -1, false),
        ('schoolAssignments', 'departmentId', 'int8'::regtype, -1, false),
        ('schoolAssignments', 'employmentPeriodId', 'int8'::regtype, -1, false),
        ('schoolAssignments', 'startsOn', 'date'::regtype, -1, false),
        ('schoolAssignments', 'endsBefore', 'date'::regtype, -1, false),
        ('schoolEmploymentPeriods', 'id', 'int8'::regtype, -1, true),
        ('schoolEmploymentPeriods', 'personId', 'int8'::regtype, -1, false),
        ('schoolEmploymentPeriods', 'startsOn', 'date'::regtype, -1, false),
        ('schoolEmploymentPeriods', 'endsBefore', 'date'::regtype, -1, false),
        ('schoolWorkloadFacts', 'id', 'int8'::regtype, -1, true),
        ('schoolWorkloadFacts', 'assignmentId', 'int8'::regtype, -1, false),
        ('schoolWorkloadFacts', 'startsOn', 'date'::regtype, -1, false),
        ('schoolWorkloadFacts', 'endsBefore', 'date'::regtype, -1, false),
        -- PostgreSQL 17 numeric typmod packs precision/scale + VARHDRSZ.
        ('schoolWorkloadFacts', 'rate', 'numeric'::regtype, ((10 << 16) | 4) + 4, false)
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
      AND a.atttypid = e.data_type AND a.atttypmod = e.typmod AND a.attnotnull = e.is_key
      AND (NOT e.is_key OR EXISTS (
          SELECT FROM pg_constraint p WHERE p.conrelid = t.oid AND p.contype = 'p'
            AND p.convalidated AND p.conkey = ARRAY[a.attnum]
      ))
)
SELECT (SELECT count(*) FROM native_tables) = (SELECT count(DISTINCT table_name) FROM expected)
   AND (SELECT count(*) FROM observed) = (SELECT count(*) FROM expected)
   AS workload_shape
\gset

\if :workload_shape
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\quit
\endif

-- fixed-hr-workload-tail
), limited_assignments AS MATERIALIZED (
    SELECT assignment_id, person_id FROM active_assignments
    WHERE NOT EXISTS (SELECT FROM blockers)
    LIMIT (:'assignment_cap'::integer + 1)
), assignment_count AS (
    SELECT count(*) AS total FROM limited_assignments
), admitted_assignments AS (
    SELECT a.* FROM limited_assignments a CROSS JOIN assignment_count n
    WHERE n.total <= :'assignment_cap'::integer
), relevant_facts AS MATERIALIZED (
    SELECT a.assignment_id, f."startsOn" AS starts_on, f."endsBefore" AS ends_before, f.rate
    FROM ONLY public."schoolWorkloadFacts" f
    LEFT JOIN admitted_assignments a ON a.assignment_id = f."assignmentId"
    WHERE EXISTS (SELECT FROM admitted_assignments)
      AND (a.assignment_id IS NOT NULL OR NOT EXISTS (
          SELECT FROM ONLY public."schoolAssignments" known WHERE known.id = f."assignmentId"
      ))
    -- Includes unresolved links; never truncate evidence to an accepted sum.
    LIMIT (:'fact_cap'::integer + 1)
), fact_count AS (
    SELECT count(*) AS total FROM relevant_facts
), classified AS (
    SELECT f.*,
           CASE
               WHEN (f.starts_on IS NOT NULL AND NOT isfinite(f.starts_on))
                 OR (f.ends_before IS NOT NULL AND NOT isfinite(f.ends_before))
                 OR f.starts_on >= f.ends_before THEN 'invalid'
               WHEN f.starts_on > p.day OR f.ends_before <= p.day THEN 'inactive'
               WHEN f.starts_on IS NULL OR f.ends_before IS NULL THEN 'incomplete'
               ELSE 'active'
           END AS state
    FROM relevant_facts f CROSS JOIN parameters p CROSS JOIN fact_count n
    WHERE n.total <= :'fact_cap'::integer
), per_assignment AS (
    SELECT a.assignment_id,
           count(*) FILTER (WHERE f.state = 'active') AS active_facts,
           count(*) FILTER (WHERE f.state IN ('invalid', 'incomplete')) AS unresolved_dates
    FROM admitted_assignments a CROSS JOIN fact_count n
    LEFT JOIN classified f ON f.assignment_id = a.assignment_id
    WHERE n.total <= :'fact_cap'::integer
    GROUP BY a.assignment_id
), active_facts AS (
    SELECT rate FROM classified WHERE assignment_id IS NOT NULL AND state = 'active'
), workload_blockers AS (
    SELECT 'no_active_assignments' AS code WHERE (SELECT total FROM assignment_count) = 0
    UNION ALL SELECT 'workload_assignment_limit' WHERE (SELECT total FROM assignment_count) > :'assignment_cap'::integer
    UNION ALL SELECT 'workload_fact_limit' WHERE (SELECT total FROM fact_count) > :'fact_cap'::integer
    UNION ALL SELECT 'unresolved_workload_assignment' WHERE EXISTS (
        SELECT FROM classified WHERE assignment_id IS NULL AND state <> 'inactive'
    )
    UNION ALL SELECT 'invalid_workload_period' WHERE EXISTS (
        SELECT FROM classified WHERE assignment_id IS NOT NULL AND state = 'invalid'
    )
    UNION ALL SELECT 'incomplete_workload_period' WHERE EXISTS (
        SELECT FROM classified WHERE assignment_id IS NOT NULL AND state = 'incomplete'
    )
    UNION ALL SELECT 'missing_active_workload' WHERE EXISTS (
        SELECT FROM per_assignment WHERE active_facts = 0 AND unresolved_dates = 0
    )
    UNION ALL SELECT 'overlapping_active_workloads' WHERE EXISTS (
        SELECT FROM per_assignment WHERE active_facts > 1
    )
    UNION ALL SELECT 'missing_workload_rate' WHERE EXISTS (
        SELECT FROM active_facts WHERE rate IS NULL
    )
    UNION ALL SELECT 'invalid_workload_rate' WHERE EXISTS (
        SELECT FROM active_facts WHERE rate::text IN ('NaN', 'Infinity', '-Infinity')
           OR rate < 0::numeric OR rate > 999999.9999::numeric OR scale(rate) <> 4
    )
)
SELECT CASE
    WHEN EXISTS (SELECT FROM blockers) THEN
        jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
    WHEN EXISTS (SELECT FROM workload_blockers) THEN
        jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM workload_blockers))
    ELSE
        (SELECT jsonb_build_object('metrics', jsonb_build_object(
            'activeAssignmentRecords', count(*), 'distinctAssignedPeople', count(DISTINCT person_id),
            'recordedRateSum', (SELECT sum(rate)::text FROM active_facts)
        )) FROM admitted_assignments)
END;
