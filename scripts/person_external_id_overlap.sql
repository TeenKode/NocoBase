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
            'schoolIdentifierSources', 'schoolPeople', 'schoolPersonExternalIds'
        )) = 3
   AS admitted
\gset

\if :admitted
SELECT EXISTS (SELECT FROM ONLY public."schoolIdentifierSources" WHERE id = :'source_id'::bigint) AS source_known
\gset
\if :source_known
WITH parameters AS (
    SELECT :'source_id'::bigint AS source_id, :'window_start'::date AS window_start, :'window_end'::date AS window_end
), candidates AS (
    SELECT s.id AS source_id, p.id AS person_id, convert_to(r."externalId"::text, 'UTF8') AS opaque_key,
           r."startsOn" AS starts_on, r."endsBefore" AS ends_before
    FROM ONLY public."schoolPersonExternalIds" r CROSS JOIN parameters w
    LEFT JOIN ONLY public."schoolIdentifierSources" s ON s.id = r."sourceId"
    LEFT JOIN ONLY public."schoolPeople" p ON p.id = r."personId"
    -- Only a positively known other source can be excluded on attribution.
    WHERE s.id = w.source_id OR s.id IS NULL
), classified AS (
    SELECT c.source_id, c.person_id, c.opaque_key, c.starts_on, c.ends_before,
           CASE
             WHEN isfinite(starts_on) AND isfinite(ends_before) AND starts_on >= ends_before THEN 'invalid'
             WHEN (isfinite(starts_on) AND starts_on >= w.window_end)
                    OR (isfinite(ends_before) AND ends_before <= w.window_start) THEN 'outside'
             WHEN isfinite(starts_on) AND isfinite(ends_before) THEN 'valid'
             ELSE 'unknown'
           END AS timing
    FROM candidates c CROSS JOIN parameters w
), relevant AS (
    SELECT source_id, person_id, opaque_key, starts_on, ends_before, timing
    FROM classified WHERE timing <> 'outside'
), qualified AS (
    SELECT r.opaque_key, r.person_id,
           daterange(greatest(r.starts_on, w.window_start), least(r.ends_before, w.window_end), '[)') AS clipped
    FROM relevant r CROSS JOIN parameters w
    WHERE r.source_id IS NOT NULL AND r.person_id IS NOT NULL
      AND octet_length(r.opaque_key) > 0 AND r.timing = 'valid'
), blockers AS (
    SELECT 'no_qualified_identifier_observations' AS code WHERE NOT EXISTS (SELECT FROM qualified)
    UNION ALL SELECT 'unresolved_mapping_source' WHERE EXISTS (SELECT FROM relevant WHERE source_id IS NULL)
    UNION ALL SELECT 'incomplete_mapping_period' WHERE EXISTS (
        SELECT FROM relevant WHERE source_id IS NOT NULL AND timing IN ('invalid', 'unknown')
    )
    UNION ALL SELECT 'unresolved_mapping_person' WHERE EXISTS (
        SELECT FROM relevant WHERE source_id IS NOT NULL AND person_id IS NULL
    )
    UNION ALL SELECT 'missing_mapping_key' WHERE EXISTS (
        SELECT FROM relevant WHERE source_id IS NOT NULL AND coalesce(octet_length(opaque_key), 0) = 0
    )
), by_person_key AS (
    -- Merge each person's intervals first; repeated rows cannot contribute
    -- extra people. Equality of bytea keys does not depend on collation.
    SELECT opaque_key, person_id, range_agg(clipped) AS presence
    FROM qualified GROUP BY opaque_key, person_id
), boundary_deltas AS (
    SELECT k.opaque_key, e.boundary, sum(e.delta) AS delta
    FROM by_person_key k CROSS JOIN LATERAL unnest(k.presence) AS span(r)
    CROSS JOIN LATERAL (VALUES (lower(span.r), 1), (upper(span.r), -1)) e(boundary, delta)
    -- Apply all starts and ends on a date together: adjacency isn't overlap.
    GROUP BY k.opaque_key, e.boundary
), active_people AS (
    SELECT opaque_key, sum(delta) OVER (PARTITION BY opaque_key ORDER BY boundary ROWS UNBOUNDED PRECEDING) AS people
    FROM boundary_deltas
)
SELECT CASE WHEN EXISTS (SELECT FROM blockers) THEN
    jsonb_build_object('blockers', (SELECT jsonb_agg(code ORDER BY code COLLATE "C") FROM blockers))
ELSE
    jsonb_build_object('metrics', jsonb_build_object(
        'qualifiedMappings', (SELECT count(*) FROM qualified),
        'observedKeys', (SELECT count(DISTINCT opaque_key) FROM qualified),
        'ambiguousKeys', (SELECT count(DISTINCT opaque_key) FROM active_people WHERE people >= 2)
    ))
END;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('unknown_identifier_source'));
\endif
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
