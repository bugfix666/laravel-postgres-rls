<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Security;

use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use InvalidArgumentException;

/** A reviewed catalog snapshot, never an automatically trusted runtime export. */
final class PolicyBaseline
{
    /**
     * @param  array<array-key, mixed>  $inventory
     * @return array<string, array<string, array{command: string, mode: string, roles: list<string>, using: ?string, check: ?string}>>
     */
    public static function decode(string $json, array $inventory, bool $requireCanonical = true): array
    {
        $inventory = self::validatedInventory($inventory);
        $raw = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($raw) || $inventory === [] || count($raw) !== count($inventory)) {
            throw new InvalidArgumentException('Baseline must cover the complete non-empty table inventory.');
        }
        $result = [];
        foreach ($inventory as $table => $names) {
            $policies = $raw[$table] ?? null;
            if (! is_array($policies) || count($policies) !== count($names)) {
                throw new InvalidArgumentException('Baseline policy count differs for '.$table.'.');
            }
            foreach ($names as $name) {
                SqlNames::identifier($name);
                $definition = $policies[$name] ?? null;
                if (! is_array($definition)) {
                    throw new InvalidArgumentException('Missing baseline policy '.$table.'.'.$name.'.');
                }
                $result[$table][$name] = PolicyDefinition::normalize($definition);
            }
            ksort($result[$table], SORT_STRING);
        }
        ksort($result, SORT_STRING);
        // Exact canonical encoding also rejects duplicate keys in reviewed JSON,
        // which PHP's decoder would otherwise silently overwrite.
        if ($requireCanonical && self::encode($result) !== $json) {
            throw new InvalidArgumentException('Reviewed baseline must be canonical JSON (including LF and final newline).');
        }

        return $result;
    }

    /**
     * @param array<array-key, mixed> $inventory
     * @return array<string, list<string>>
     */
    private static function validatedInventory(array $inventory): array
    {
        if ($inventory === []) {
            throw new InvalidArgumentException('Baseline must cover the complete non-empty table inventory.');
        }

        $validated = [];
        foreach ($inventory as $table => $names) {
            if (! is_string($table) || ! is_array($names) || ! array_is_list($names) || $names === []) {
                throw new InvalidArgumentException('Baseline requires an exact, non-empty policy inventory per table.');
            }
            SqlNames::identifier($table);

            $validatedNames = [];
            foreach ($names as $name) {
                if (! is_string($name)) {
                    throw new InvalidArgumentException('Policy inventory names must be strings.');
                }
                SqlNames::identifier($name);
                $validatedNames[] = $name;
            }

            if (count(array_unique($validatedNames, SORT_STRING)) !== count($validatedNames)) {
                throw new InvalidArgumentException('Baseline requires an exact, non-empty policy inventory per table.');
            }

            $validated[$table] = $validatedNames;
        }

        return $validated;
    }

    /** @param array<string, array<string, array<string, mixed>>> $definitions */
    public static function encode(array $definitions): string
    {
        return json_encode($definitions, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
    }
}
