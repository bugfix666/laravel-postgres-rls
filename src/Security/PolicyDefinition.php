<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Security;

use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
use InvalidArgumentException;

/** @internal Exact catalog definition, not an SQL semantic equivalence checker. */
final class PolicyDefinition
{
    /** @param array<array-key, mixed> $definition
     * @return array{command: string, mode: string, roles: list<string>, using: ?string, check: ?string}
     */
    public static function normalize(array $definition): array
    {
        $keys = ['command', 'mode', 'roles', 'using', 'check'];
        if (count($definition) !== count($keys) || array_diff($keys, array_keys($definition)) !== []) {
            throw new InvalidArgumentException('Policy definitions require command, mode, roles, using and check.');
        }

        $command = $definition['command'] ?? null;
        $mode = $definition['mode'] ?? null;
        $roles = $definition['roles'] ?? null;
        $using = $definition['using'] ?? null;
        $check = $definition['check'] ?? null;

        if (! is_string($command) || PolicyCommand::tryFrom($command) === null
            || ! is_string($mode) || PolicyMode::tryFrom($mode) === null) {
            throw new InvalidArgumentException('Invalid policy command or mode.');
        }
        if (! is_array($roles) || ! array_is_list($roles) || $roles === []) {
            throw new InvalidArgumentException('Policy roles must be a non-empty list; use PUBLIC explicitly.');
        }

        $validatedRoles = [];
        foreach ($roles as $role) {
            if (! is_string($role) || $role === '' || str_contains($role, "\0")) {
                throw new InvalidArgumentException('Invalid policy role.');
            }
            $validatedRoles[] = $role;
        }
        if (count(array_unique($validatedRoles, SORT_STRING)) !== count($validatedRoles)) {
            throw new InvalidArgumentException('Duplicate policy role.');
        }
        sort($validatedRoles, SORT_STRING);

        if (($using !== null && (! is_string($using) || trim($using) === '' || str_contains($using, "\0")))
            || ($check !== null && (! is_string($check) || trim($check) === '' || str_contains($check, "\0")))) {
            throw new InvalidArgumentException('Expected an exact catalog predicate or null.');
        }

        // PostgreSQL permits omitted predicates. For ALL/UPDATE, an omitted
        // WITH CHECK inherits USING; an omitted USING is permissive. For
        // INSERT, USING is not a legal clause; SELECT/DELETE cannot use CHECK.
        // This is catalog normalization, not the stricter migration API policy.
        $predicatesMatchCommand = match ($command) {
            'INSERT' => $using === null,
            'SELECT', 'DELETE' => $check === null,
            'UPDATE', 'ALL' => true,
            default => false,
        };
        if (! $predicatesMatchCommand) {
            throw new InvalidArgumentException('Predicates do not match the policy command.');
        }

        return ['command' => $command, 'mode' => $mode, 'roles' => $validatedRoles,
            'using' => $using, 'check' => $check];
    }

    /** @return array{command: string, mode: string, roles: list<string>, using: ?string, check: ?string} */
    public static function fromCatalog(object $policy): array
    {
        return self::normalize([
            'command' => $policy->command,
            'mode' => $policy->mode,
            'roles' => json_decode($policy->roles_json, true, 512, JSON_THROW_ON_ERROR),
            'using' => $policy->using_expression,
            'check' => $policy->check_expression,
        ]);
    }
}
