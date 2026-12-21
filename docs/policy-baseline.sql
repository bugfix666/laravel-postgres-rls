-- Reference export ONLY. Run on a disposable DB built from reviewed migrations.
-- Same PostgreSQL version and search_path as the audit. Review against source,
-- never blindly accept a runtime snapshot. Change both public references to the intended schema.
-- Match the consuming connection search_path for canonical expression rendering.
SET search_path TO public;
WITH definitions AS (
    SELECT c.relname::text AS table_name, p.polname::text AS policy_name,
           jsonb_build_object(
               'command', CASE p.polcmd WHEN '*' THEN 'ALL' WHEN 'r' THEN 'SELECT'
                   WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE' WHEN 'd' THEN 'DELETE' END,
               'mode', CASE WHEN p.polpermissive THEN 'PERMISSIVE' ELSE 'RESTRICTIVE' END,
               'roles', (SELECT pg_catalog.json_agg(CASE WHEN role_id.oid = 0 THEN 'PUBLIC'
                   ELSE pg_catalog.quote_ident(r.rolname) END)
                   FROM pg_catalog.unnest(p.polroles) AS role_id(oid)
                   LEFT JOIN pg_catalog.pg_roles r ON r.oid = role_id.oid),
               'using', pg_catalog.pg_get_expr(p.polqual, p.polrelid, false),
               'check', pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid, false)
           ) AS definition
    FROM pg_catalog.pg_policy p
    JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
), tables AS (
    SELECT table_name, jsonb_object_agg(policy_name, definition) AS policies
    FROM definitions GROUP BY table_name
)
SELECT jsonb_pretty(jsonb_object_agg(table_name, policies)) AS candidate_policy_definitions FROM tables;
