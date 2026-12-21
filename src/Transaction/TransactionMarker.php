<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Transaction;

use LogicException;
use PDO;

/** @internal Transaction-local identity, not an authorization secret. */
final class TransactionMarker
{
    public const SETTING = 'laravel_rls.scope_token';

    public static function establish(PDO $pdo): string
    {
        if (! $pdo->inTransaction()) {
            throw new LogicException('RLS transaction marker requires an active transaction.');
        }
        $marker = bin2hex(random_bytes(32));
        // Hex-only internal token. Direct PDO avoids Laravel query logging/retry.
        if ($pdo->exec("SELECT pg_catalog.set_config('".self::SETTING."', '".$marker."', true)") === false) {
            throw new LogicException('Could not establish RLS transaction ownership marker.');
        }

        return $marker;
    }

    public static function assert(PDO $pdo, string $marker): void
    {
        if (! $pdo->inTransaction()) {
            throw new LogicException('RLS owned transaction was closed.');
        }
        $statement = $pdo->query("SELECT pg_catalog.current_setting('".self::SETTING."', true)");
        if ($statement === false || $statement->fetchColumn() !== $marker) {
            throw new LogicException('RLS owned transaction marker changed.');
        }
    }
}
