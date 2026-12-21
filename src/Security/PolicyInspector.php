<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Security;

use Closure;
use Illuminate\Database\Connection;

/** @internal Read and compare exact policy catalog data; never expose raw predicates in reports. */
final readonly class PolicyInspector
{
    public function __construct(private Connection $connection) {}

    /**
     * @param  list<string>  $expected
     * @param  array<string, array<string, mixed>>  $definitions
     * @param  Closure(string, bool): void  $add
     */
    public function inspect(string $qualified, int|string $oid, array $expected, array $definitions, Closure $add): void
    {
        $policies = $this->connection->select(<<<'SQL'
            SELECT p.polname AS name,
                   CASE p.polcmd WHEN '*' THEN 'ALL' WHEN 'r' THEN 'SELECT'
                       WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE' WHEN 'd' THEN 'DELETE' END AS command,
                   CASE WHEN p.polpermissive THEN 'PERMISSIVE' ELSE 'RESTRICTIVE' END AS mode,
                   (SELECT pg_catalog.json_agg(CASE WHEN role_id.oid = 0 THEN 'PUBLIC' ELSE pg_catalog.quote_ident(r.rolname) END)::text
                    FROM pg_catalog.unnest(p.polroles) AS role_id(oid)
                    LEFT JOIN pg_catalog.pg_roles r ON r.oid = role_id.oid) AS roles_json,
                   pg_catalog.pg_get_expr(p.polqual, p.polrelid, false) AS using_expression,
                   pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid, false) AS check_expression,
                   (p.polpermissive AND EXISTS (
                       SELECT 1 FROM pg_catalog.unnest(p.polroles) AS role_id(oid)
                       WHERE CASE WHEN role_id.oid = 0 THEN true
                                  ELSE pg_catalog.pg_has_role(current_user, role_id.oid, 'USAGE') END
                   ))::int AS applicable
            FROM pg_catalog.pg_policy p WHERE p.polrelid = ? ORDER BY p.polname
            SQL, [$oid], false);
        $actual = array_map(static fn (object $policy): string => (string) $policy->name, $policies);
        $applicable = array_filter($policies, static fn (object $policy): bool => (int) $policy->applicable === 1);
        $add($qualified.' applicable permissive policy exists', $applicable !== []);
        if ($expected !== []) {
            $expected = array_values(array_unique($expected));
            sort($expected, SORT_STRING);
            sort($actual, SORT_STRING);
            $add($qualified.' exact policy-name inventory', $expected === $actual);
        }
        if ($definitions !== []) {
            $byName = [];
            foreach ($policies as $policy) {
                $byName[(string) $policy->name] = PolicyDefinition::fromCatalog($policy);
            }
            foreach ($definitions as $name => $definition) {
                foreach ($definition as $field => $value) {
                    // Do not emit predicate text or role details in diagnostic reports.
                    $add($qualified.'.'.$name.' exact '.$field, isset($byName[$name]) && $byName[$name][$field] === $value);
                }
            }
        }
    }
}
