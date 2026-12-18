BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL row_security = off;
SET LOCAL statement_timeout = '20s';
SET LOCAL lock_timeout = '3s';

-- The operator must verify the restored archive separately. Do not read a
-- same-named view, unexpected/inherited table or partial RLS projection.
SELECT current_database() = :'snapshot'
   AND current_setting('server_version_num')::integer BETWEEN 170000 AND 179999
   AND current_setting('server_encoding') = 'UTF8'
   AND current_setting('transaction_read_only') = 'on'
   AND current_setting('transaction_isolation') = 'repeatable read'
   AND NOT EXISTS (SELECT FROM pg_stat_activity
                   WHERE datname = current_database() AND pid <> pg_backend_pid()
                     AND backend_type IS DISTINCT FROM 'autovacuum worker')
   AND EXISTS (
       SELECT FROM pg_class d
       JOIN pg_namespace n ON n.oid = d.relnamespace
       JOIN pg_attribute i ON i.attrelid = d.oid AND i.attname = 'id'
       JOIN pg_attribute p ON p.attrelid = d.oid AND p.attname = 'parentId'
       WHERE n.nspname = 'public' AND d.relname = 'departments'
         AND d.relkind = 'r' AND d.relpersistence = 'p'
         AND NOT d.relrowsecurity AND NOT d.relforcerowsecurity
         AND i.attnum > 0 AND i.atttypid = 'pg_catalog.int8'::regtype AND i.attnotnull AND NOT i.attisdropped
         AND p.attnum > 0 AND p.atttypid = 'pg_catalog.int8'::regtype AND NOT p.attnotnull AND NOT p.attisdropped
         AND EXISTS (SELECT FROM pg_constraint k WHERE k.conrelid = d.oid
                     AND k.contype = 'p' AND k.convalidated AND k.conkey = ARRAY[i.attnum])
         AND NOT EXISTS (SELECT FROM pg_inherits h WHERE h.inhparent = d.oid OR h.inhrelid = d.oid)
   ) AS admitted
\gset

\if :admitted
WITH edges AS MATERIALIZED (
    SELECT id::text AS node, "parentId"::text AS parent
    FROM ONLY public.departments
    LIMIT (:'max_nodes'::integer + 1)
)
SELECT CASE WHEN count(*) > :'max_nodes'::integer THEN
    jsonb_build_object('blockers', jsonb_build_array('department_inventory_limit'))
ELSE
    jsonb_build_object('edges', coalesce(jsonb_agg(jsonb_build_array(node, parent)), '[]'::jsonb))
END FROM edges;
\else
SELECT jsonb_build_object('blockers', jsonb_build_array('snapshot_not_admitted'));
\endif

COMMIT;
