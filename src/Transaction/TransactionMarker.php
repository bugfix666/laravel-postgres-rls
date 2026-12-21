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

    public static function assert(PDO $pdo, string $marker, bool $requireTemporaryIsolation = false, ?string $expectedSearchPath = null): void
    {
        if (! $pdo->inTransaction()) {
            throw new LogicException('RLS owned transaction was closed.');
        }
        $statement = $pdo->query(<<<'SQL'
            SELECT pg_catalog.current_setting('laravel_rls.scope_token', true) AS marker,
                   (current_user = session_user)::int AS same_role,
                   (pg_catalog.current_setting('row_security') = 'on')::int AS row_security_on,
                   (pg_catalog.pg_my_temp_schema() = 0)::int AS no_temp_schema,
                   (NOT pg_catalog.has_database_privilege(current_user, current_database(), 'TEMPORARY'))::int AS no_temp_privilege,
                   pg_catalog.array_to_json(pg_catalog.current_schemas(false))::text AS search_path
            SQL);
        $state = $statement === false ? false : $statement->fetch(PDO::FETCH_ASSOC);
        if (! is_array($state)
            || $state['marker'] !== $marker
            || (int) $state['same_role'] !== 1
            || (int) $state['row_security_on'] !== 1
            || ($requireTemporaryIsolation && (int) $state['no_temp_schema'] !== 1)
            || ($requireTemporaryIsolation && (int) $state['no_temp_privilege'] !== 1)
            || ($expectedSearchPath !== null && $state['search_path'] !== $expectedSearchPath)) {
            throw new LogicException('RLS owned transaction marker changed or role/row-security/temporary-table/search_path state changed.');
        }
    }
}
