<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Security;

use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
use InvalidArgumentException;

/** @internal Exact catalog definition, not an SQL semantic equivalence checker. */
final class PolicyDefinition
{
    /** @param array<mixed> $definition
     * @return array{command: string, mode: string, roles: list<string>, using: ?string, check: ?string}
     */
    public static function normalize(array $definition): array
    {
        $keys = ['command', 'mode', 'roles', 'using', 'check'];
        if (count($definition) !== count($keys) || array_diff($keys, array_keys($definition)) !== []) {
            throw new InvalidArgumentException('Policy definitions require command, mode, roles, using and check.');
        }
        if (! is_string($definition['command']) || PolicyCommand::tryFrom($definition['command']) === null
            || ! is_string($definition['mode']) || PolicyMode::tryFrom($definition['mode']) === null) {
            throw new InvalidArgumentException('Invalid policy command or mode.');
        }
        $roles = $definition['roles'];
        if (! is_array($roles) || ! array_is_list($roles) || $roles === []) {
            throw new InvalidArgumentException('Policy roles must be a non-empty list; use PUBLIC explicitly.');
        }
        foreach ($roles as $role) {
            if (! is_string($role) || $role === '' || str_contains($role, "\0")) {
                throw new InvalidArgumentException('Invalid policy role.');
            }
        }
        if (count(array_unique($roles, SORT_STRING)) !== count($roles)) {
            throw new InvalidArgumentException('Duplicate policy role.');
        }
        sort($roles, SORT_STRING);
        foreach (['using', 'check'] as $key) {
            $value = $definition[$key];
            if ($value !== null && (! is_string($value) || trim($value) === '' || str_contains($value, "\0"))) {
                throw new InvalidArgumentException('Expected an exact catalog predicate or null.');
            }
        }
        if (($definition['command'] === 'INSERT' && $definition['using'] !== null)
            || (in_array($definition['command'], ['SELECT', 'DELETE'], true) && $definition['check'] !== null)) {
            throw new InvalidArgumentException('Predicates do not match the policy command.');
        }

        return ['command' => $definition['command'], 'mode' => $definition['mode'], 'roles' => $roles,
            'using' => $definition['using'], 'check' => $definition['check']];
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
