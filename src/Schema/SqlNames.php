<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Schema;

use InvalidArgumentException;

/** @internal */
final class SqlNames
{
    public static function setting(string $name): string
    {
        if (! preg_match('/\A[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+\z/D', $name)) {
            throw new InvalidArgumentException('Expected a qualified lowercase PostgreSQL custom setting name.');
        }

        return $name;
    }

    public static function identifier(string $name): string
    {
        if (strlen($name) > 63 || ! preg_match('/\A[A-Za-z_][A-Za-z0-9_]*\z/D', $name)) {
            throw new InvalidArgumentException('Invalid PostgreSQL identifier.');
        }

        return '"'.$name.'"';
    }

    public static function table(string $name): string
    {
        $parts = explode('.', $name);
        if (count($parts) > 2) {
            throw new InvalidArgumentException('Expected table or schema.table.');
        }

        return implode('.', array_map(self::identifier(...), $parts));
    }
}
