<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Security;

use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use Illuminate\Database\Connection;
use InvalidArgumentException;
use LogicException;
use RuntimeException;

/** Read-only catalog audit; cannot prove the semantics of arbitrary policy predicates. */
final readonly class RlsStatus
{
    public function __construct(private Connection $connection) {}

    /**
     * @param  array<array-key, mixed>  $tables  Untrusted table inventory; [] policy lists mean presence only.
     * @param  array<array-key, mixed>  $definitions  Untrusted reviewed catalog definitions by table and policy name.
     * @return array{role: string, database: string, checks: list<array{check: string, passed: bool}>}
     */
    public function inspect(string $schema, array $tables, array $definitions = [], bool $strictPolicies = false, bool $completeSchema = false): array
    {
        SqlNames::identifier($schema);
        $tables = self::validatedTables($tables);
        if ($tables === []) {
            throw new InvalidArgumentException('At least one RLS table must be configured.');
        }
        $definitions = self::validatedDefinitions($definitions, $tables);
        if ($this->connection->getDriverName() !== 'pgsql') {
            throw new LogicException('PostgreSQL is required for RLS status.');
        }
        if ($this->connection->transactionLevel() !== 0) {
            throw new LogicException('Run RLS status outside an application transaction.');
        }
        $reader = $this->connection->getRawReadPdo();
        if ($reader !== null && $reader !== $this->connection->getRawPdo()) {
            throw new LogicException('RLS status requires an unsplit runtime connection.');
        }
        $direct = $this->connection->getRawDirectPdo();
        if ($direct !== null && $direct !== $this->connection->getRawPdo()) {
            throw new LogicException('RLS status requires no separate direct connection.');
        }
        // MEMBER deliberately over-approximates reachable roles, including memberships
        // that are not currently inherited or SET-enabled (conservative audit).
        $role = $this->connection->selectOne(<<<'SQL'
            SELECT current_user AS role_name, current_database() AS database_name,
                   (current_user = session_user)::int AS same_role,
                   (current_setting('row_security') = 'on')::int AS row_security_on,
                   (NOT EXISTS (
                       SELECT 1 FROM pg_catalog.pg_roles r
                       WHERE pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
                         AND (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication
                           OR r.rolname IN ('pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
                           OR pg_catalog.has_database_privilege(r.oid, current_database(), 'CREATE')
                           OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE'))
                   ))::int AS safe_roles,
                   pg_catalog.has_schema_privilege(current_user, n.oid, 'USAGE')::int AS schema_usage
            FROM pg_catalog.pg_namespace n WHERE n.nspname = ?
            SQL, [$schema], false);
        if ($role === null) {
            throw new RuntimeException('Configured PostgreSQL schema was not found.');
        }
        $checks = [];
        $add = static function (string $check, bool $passed) use (&$checks): void {
            $checks[] = ['check' => $check, 'passed' => $passed];
        };
        $add('Current role equals login role', (int) $role->same_role === 1);
        $add('row_security is on', (int) $role->row_security_on === 1);
        $add('No dangerous role attributes, memberships or database/schema CREATE', (int) $role->safe_roles === 1);
        $add('Runtime has schema USAGE', (int) $role->schema_usage === 1);
        if ($completeSchema) {
            $inventory = $this->connection->select(<<<'SQL'
                SELECT c.relname AS name
                FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = ? AND c.relkind IN ('r', 'p')
                  AND (c.relrowsecurity OR c.relforcerowsecurity)
                ORDER BY c.relname
                SQL, [$schema], false);
            $actualTables = array_map(static fn (object $row): string => (string) $row->name, $inventory);
            $expectedTables = array_keys($tables);
            sort($actualTables, SORT_STRING);
            sort($expectedTables, SORT_STRING);
            $add($schema.' exact RLS table inventory', $actualTables === $expectedTables);
        }
        $inspector = new PolicyInspector($this->connection);
        foreach ($tables as $table => $expected) {
            $qualified = $schema.'.'.$table;
            if ($strictPolicies) {
                $add($qualified.' full policy definitions configured', isset($definitions[$table]));
            }
            $row = $this->connection->selectOne(<<<'SQL'
                SELECT c.oid, c.relrowsecurity::int AS enabled, c.relforcerowsecurity::int AS forced,
                       (NOT pg_catalog.pg_has_role(current_user, c.relowner, 'MEMBER'))::int AS not_owner,
                       (NOT EXISTS (
                           SELECT 1 FROM pg_catalog.pg_roles r
                           WHERE pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
                             AND (pg_catalog.has_table_privilege(r.oid, c.oid, 'TRUNCATE')
                               OR pg_catalog.has_table_privilege(r.oid, c.oid, 'TRIGGER'))
                       ))::int AS safe_grants
                FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = ? AND c.relname = ? AND c.relkind IN ('r', 'p')
                SQL, [$schema, $table], false);
            $add($qualified.' exists as a table', $row !== null);
            if ($row === null) {
                continue;
            }
            $add($qualified.' ENABLE RLS', (int) $row->enabled === 1);
            $add($qualified.' FORCE RLS', (int) $row->forced === 1);
            $add($qualified.' runtime cannot own table via membership', (int) $row->not_owner === 1);
            $add($qualified.' no reachable TRUNCATE/TRIGGER grant', (int) $row->safe_grants === 1);
            $inspector->inspect($qualified, $row->oid, $expected, $definitions[$table] ?? [], $add);
        }

        return ['role' => (string) $role->role_name, 'database' => (string) $role->database_name, 'checks' => $checks];
    }

    /**
     * @param array<array-key, mixed> $tables
     * @return array<string, list<string>>
     */
    private static function validatedTables(array $tables): array
    {
        $validated = [];

        foreach ($tables as $table => $policies) {
            if (! is_string($table) || ! is_array($policies) || ! array_is_list($policies)) {
                throw new InvalidArgumentException('RLS tables must map table names to lists of policy names.');
            }
            SqlNames::identifier($table);

            $validatedPolicies = [];
            foreach ($policies as $policy) {
                if (! is_string($policy)) {
                    throw new InvalidArgumentException('Policy names must be strings.');
                }
                SqlNames::identifier($policy);
                $validatedPolicies[] = $policy;
            }

            if (count(array_unique($validatedPolicies, SORT_STRING)) !== count($validatedPolicies)) {
                throw new InvalidArgumentException('RLS policy inventories must not contain duplicate names.');
            }

            $validated[$table] = $validatedPolicies;
        }

        return $validated;
    }

    /**
     * @param array<array-key, mixed> $definitions
     * @param array<string, list<string>> $tables
     * @return array<string, array<string, array{command: string, mode: string, roles: list<string>, using: ?string, check: ?string}>>
     */
    private static function validatedDefinitions(array $definitions, array &$tables): array
    {
        $validated = [];

        foreach ($definitions as $table => $policies) {
            if (! is_string($table) || ! array_key_exists($table, $tables) || ! is_array($policies) || $policies === []) {
                throw new InvalidArgumentException('Definitions must cover policies of a configured table.');
            }

            $validatedPolicies = [];
            foreach ($policies as $name => $definition) {
                if (! is_string($name) || ! is_array($definition)) {
                    throw new InvalidArgumentException('Invalid policy definition.');
                }
                SqlNames::identifier($name);
                $validatedPolicies[$name] = PolicyDefinition::normalize($definition);
            }

            $names = array_keys($validatedPolicies);
            sort($names, SORT_STRING);
            $expected = $tables[$table];
            sort($expected, SORT_STRING);
            if ($expected !== [] && $expected !== $names) {
                throw new InvalidArgumentException('Policy definitions must cover the exact configured inventory.');
            }

            $tables[$table] = $names;
            $validated[$table] = $validatedPolicies;
        }

        return $validated;
    }
}
