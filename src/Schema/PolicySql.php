<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Schema;

use InvalidArgumentException;

/** Compile reviewed migration SQL. Never pass user/LLM input as a predicate. */
final class PolicySql
{
    /** @return list<string> */
    public static function enable(string $table): array
    {
        $table = SqlNames::table($table);

        return ["ALTER TABLE {$table} ENABLE ROW LEVEL SECURITY", "ALTER TABLE {$table} FORCE ROW LEVEL SECURITY"];
    }

    /** @return list<string> */
    public static function disable(string $table): array
    {
        $table = SqlNames::table($table);

        return ["ALTER TABLE {$table} NO FORCE ROW LEVEL SECURITY", "ALTER TABLE {$table} DISABLE ROW LEVEL SECURITY"];
    }

    public static function drop(string $table, string $name): string
    {
        return 'DROP POLICY IF EXISTS '.SqlNames::identifier($name).' ON '.SqlNames::table($table);
    }

    public static function settingExpression(string $name, string $type = 'text'): string
    {
        SqlNames::setting($name);
        if (! in_array($type, ['text', 'uuid', 'bigint', 'integer'], true)) {
            throw new InvalidArgumentException('Unsupported RLS setting type.');
        }
        $expression = "NULLIF(pg_catalog.current_setting('{$name}', true), '')";

        return $type === 'text' ? $expression : $expression.'::'.$type;
    }

    /** @param array<array-key, mixed> $roles Explicit PostgreSQL roles, or [] for PUBLIC. */
    public static function create(
        string $table,
        string $name,
        ?string $using = null,
        ?string $check = null,
        PolicyCommand $command = PolicyCommand::All,
        array $roles = [],
        PolicyMode $mode = PolicyMode::Permissive,
    ): string {
        if (($using !== null && trim($using) === '') || ($check !== null && trim($check) === '')
            || ($command === PolicyCommand::Insert && ($using !== null || $check === null))
            || (in_array($command, [PolicyCommand::Select, PolicyCommand::Delete], true) && ($using === null || $check !== null))
            || (in_array($command, [PolicyCommand::All, PolicyCommand::Update], true) && ($using === null || $check === null))) {
            throw new InvalidArgumentException('Explicit predicates must match the policy command.');
        }
        $roles = self::validatedRoles($roles);
        $sql = 'CREATE POLICY '.SqlNames::identifier($name).' ON '.SqlNames::table($table);
        if ($mode === PolicyMode::Restrictive) {
            $sql .= ' AS RESTRICTIVE';
        }
        $sql .= ' FOR '.$command->value;
        if ($roles !== []) {
            $sql .= ' TO '.implode(', ', array_map(SqlNames::identifier(...), $roles));
        }
        if ($using !== null) {
            $sql .= ' USING ('.$using.')';
        }
        if ($check !== null) {
            $sql .= ' WITH CHECK ('.$check.')';
        }

        return $sql;
    }

    /**
     * Alter only specified fields. null preserves a field; [] roles means PUBLIC.
     * Command/mode cannot be changed by PostgreSQL ALTER POLICY. Predicates are trusted migration SQL.
     *
     * @param  array<array-key, mixed>|null  $roles
     */
    public static function alter(string $table, string $name, ?string $using = null, ?string $check = null, ?array $roles = null): string
    {
        if ($using === null && $check === null && $roles === null) {
            throw new InvalidArgumentException('Specify explicit policy changes.');
        }
        if (($using !== null && trim($using) === '') || ($check !== null && trim($check) === '')) {
            throw new InvalidArgumentException('Specify explicit policy changes.');
        }
        $validatedRoles = $roles === null ? null : self::validatedRoles($roles);

        $sql = 'ALTER POLICY '.SqlNames::identifier($name).' ON '.SqlNames::table($table);
        if ($validatedRoles !== null) {
            $sql .= ' TO '.($validatedRoles === [] ? 'PUBLIC' : implode(', ', array_map(SqlNames::identifier(...), $validatedRoles)));
        }
        if ($using !== null) {
            $sql .= ' USING ('.$using.')';
        }
        if ($check !== null) {
            $sql .= ' WITH CHECK ('.$check.')';
        }

        return $sql;
    }

    /**
     * @param array<array-key, mixed> $roles
     * @return list<string>
     */
    private static function validatedRoles(array $roles): array
    {
        if (! array_is_list($roles)) {
            throw new InvalidArgumentException('Policy roles must be a list.');
        }

        $validated = [];
        foreach ($roles as $role) {
            if (! is_string($role)) {
                throw new InvalidArgumentException('Policy roles must be strings.');
            }
            $validated[] = $role;
        }

        if (count(array_unique($validated, SORT_STRING)) !== count($validated)) {
            throw new InvalidArgumentException('Policy roles must not contain duplicates.');
        }

        return $validated;
    }
}
