<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Context;

use Bugfix666\LaravelPostgresRls\Connection\ConnectionGuard;
use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use Bugfix666\LaravelPostgresRls\Transaction\TransactionGuard;
use Bugfix666\LaravelPostgresRls\Transaction\TransactionMarker;
use Closure;
use Illuminate\Database\Connection;
use InvalidArgumentException;
use LogicException;
use PDO;
use SensitiveParameter;
use Throwable;

/** Connection-bound GUC lifecycle. Authorization remains the caller's responsibility. */
final class RlsContext implements RlsContextContract
{
    private readonly ConnectionGuard $guard;

    private readonly TransactionGuard $transactions;

    public function __construct(private readonly Connection $connection)
    {
        $this->guard = new ConnectionGuard($connection);
        $this->transactions = new TransactionGuard($connection);
    }

    public function supportsRls(): bool
    {
        return $this->connection->getDriverName() === 'pgsql';
    }

    public function setLocal(string $name, #[SensitiveParameter] string $value): void
    {
        $this->setManyLocal([$name => $value]);
    }

    /** @param array<string, string> $settings */
    public function setManyLocal(#[SensitiveParameter] array $settings): void
    {
        $this->guard->requirePostgres();
        if ($this->connection->transactionLevel() < 1) {
            throw new LogicException('Transaction-local RLS context requires an active transaction.');
        }
        if ($this->transactionPooling() && $this->guard->scope() === null) {
            throw new LogicException('Transaction pooling requires an explicit RLS transaction scope.');
        }
        $this->guard->assertTransactionState();
        $this->writeMany($settings, true);
    }

    /** Use only on a dedicated/session-affine connection, never transaction pooling. */
    public function setSession(string $name, #[SensitiveParameter] string $value): void
    {
        $this->setManySession([$name => $value]);
    }

    /** @param array<string, string> $settings */
    public function setManySession(#[SensitiveParameter] array $settings): void
    {
        $this->guard->requirePostgres();
        $this->requireSessionAffinity();
        $scope = $this->guard->scope();
        if ($scope === null) {
            throw new LogicException('Session settings require an active isolated session scope.');
        }
        if ($scope->marker !== null && ! $scope->completing) {
            throw new LogicException('Session settings are forbidden inside an owned RLS transaction.');
        }
        if ($this->connection->transactionLevel() !== 0) {
            throw new LogicException('Session settings must be installed outside a transaction.');
        }
        $this->writeMany($settings, false);
    }

    /** @param list<string> $names */
    public function clear(array $names): void
    {
        $this->guard->requirePostgres();
        $this->requireSessionAffinity();
        $names = $this->validateNames($names);
        $this->assertScopeNames($names);
        $scope = $this->guard->scope();
        if ($scope !== null && $scope->marker !== null && ! $scope->completing) {
            throw new LogicException('Session cleanup is forbidden inside an owned RLS transaction.');
        }
        // Validate the physical transaction before the first session/local clear.
        $this->guard->assertTransactionState();
        try {
            foreach ($names as $name) {
                $this->writeMany([$name => ''], false);
                if ($this->connection->transactionLevel() > 0) {
                    $this->writeMany([$name => ''], true);
                }
            }
        } catch (Throwable $error) {
            $this->connection->disconnect();
            throw $error;
        }
    }

    /**
     * Clear declared settings on entry and exit, roll back leaked transactions.
     * A session scope starts outside any existing transaction; cleanup cannot be undone by caller rollback.
     *
     * @template T
     *
     * @param  list<string>  $names
     * @param  Closure(): T  $operation
     * @return T
     */
    public function runIsolatedSession(array $names, Closure $operation): mixed
    {
        $this->guard->requirePostgres();
        $this->requireSessionAffinity();

        return $this->transactions->runScope($this->validatedScopeNames($names), $operation, fn () => $this->clear($names));
    }

    /**
     * Own one outermost transaction; no implicit retry of application side effects.
     *
     * @template T
     *
     * @param  array<string, string>  $settings
     * @param  Closure(): T  $operation
     * @return T
     */
    public function transaction(#[SensitiveParameter] array $settings, Closure $operation): mixed
    {
        $this->guard->requirePostgres();
        Identity::validateSettings($settings);
        if ($this->connection->transactionLevel() !== 0) {
            throw new LogicException('RLS transaction helper requires an outermost transaction.');
        }

        $pooled = $this->transactionPooling();
        if ($pooled && $this->connection instanceof GuardedPostgresConnection) {
            // Order is immaterial, but every declared setting must be overwritten.
            $actual = array_keys($settings);
            $expected = $this->connection->poolingSettingNames();
            sort($actual);
            sort($expected);
            if ($actual !== $expected) {
                throw new LogicException('Transaction pooling requires all declared RLS settings.');
            }
        }

        return $this->transactions->runScope(
            $this->validatedScopeNames(array_keys($settings)),
            fn () => $this->transactions->runOwned(function () use ($settings, $pooled): void {
                if ($pooled) {
                    $this->assertCleanPooledTransaction(array_keys($settings));
                }
                $this->setManyLocal($settings);
            }, $operation),
            $pooled ? null : fn () => $this->clear(array_keys($settings)),
        );
    }

    /** @param list<string> $names */
    private function assertCleanPooledTransaction(array $names): void
    {
        // Never attempt session cleanup on a borrowed backend. Reject residual
        // claims instead, so a contaminated pool cannot silently be trusted.
        foreach ([...$names, TransactionMarker::SETTING] as $name) {
            $row = $this->connection->selectOne("select nullif(pg_catalog.current_setting(?, true), '') as value", [$name], false);
            if ($row === null || ! property_exists($row, 'value') || $row->value !== null) {
                throw new LogicException('Transaction pool contains residual RLS settings.');
            }
        }

        if (! $this->connection instanceof GuardedPostgresConnection) {
            throw new LogicException('Transaction pooling requires GuardedPostgresConnection.');
        }
        $expectedSearchPath = json_encode($this->connection->poolingSearchPath(), JSON_THROW_ON_ERROR);
        $state = $this->connection->selectOne(<<<'SQL'
            SELECT (current_user = session_user)::int AS same_role,
                   (pg_catalog.current_setting('row_security') = 'on')::int AS row_security_on,
                   (pg_catalog.pg_my_temp_schema() = 0)::int AS no_temp_schema,
                   (NOT pg_catalog.has_database_privilege(current_user, current_database(), 'TEMPORARY'))::int AS no_temp_privilege,
                   pg_catalog.array_to_json(pg_catalog.current_schemas(false))::text AS search_path
            SQL, [], false);
        if ($state === null
            || (int) $state->same_role !== 1
            || (int) $state->row_security_on !== 1
            || (int) $state->no_temp_schema !== 1
            || (int) $state->no_temp_privilege !== 1
            || $state->search_path !== $expectedSearchPath) {
            throw new LogicException('Transaction pool backend session state is not clean (including search_path).');
        }
    }

    private function transactionPooling(): bool
    {
        return $this->connection instanceof GuardedPostgresConnection && $this->connection->usesTransactionPooling();
    }

    private function requireSessionAffinity(): void
    {
        if ($this->transactionPooling()) {
            throw new LogicException('Session RLS operations are forbidden in transaction pooling.');
        }
    }

    /**
     * Resolve already-authorized settings afresh for each invocation, then use the same guarded transaction.
     * Resolver runs before opening the scope; it must not read tenant-protected resources without authorization.
     *
     * @template T
     *
     * @param  string  $reference  Untrusted opaque reference authorized by the resolver.
     * @param  Closure(): T  $operation
     * @return T
     */
    public function transactionFor(IdentityResolverContract $resolver, string $reference, Closure $operation): mixed
    {
        $this->guard->requirePostgres();
        if ($this->connection->transactionLevel() !== 0) {
            throw new LogicException('RLS transaction helper requires an outermost transaction.');
        }

        if ($this->guard->scope() !== null) {
            throw new LogicException('Overlapping RLS session scopes are not supported.');
        }
        $this->guard->assertPinnedConnection();

        IdentityResolver::validateReference($reference);

        return $this->transaction($resolver->resolve($reference)->settings(), $operation);
    }

    /** @param array<string, string> $settings */
    private function writeMany(#[SensitiveParameter] array $settings, bool $local): void
    {
        Identity::validateSettings($settings);
        $this->assertScopeNames(array_keys($settings));
        $this->guard->assertPinnedConnection();
        if ($settings === []) {
            return;
        }
        if (! $this->connection instanceof GuardedPostgresConnection) {
            throw new LogicException('RLS context requires GuardedPostgresConnection.');
        }

        $pdo = $this->connection->getRawPdo();
        if (! $pdo instanceof PDO) {
            throw new LogicException('RLS context requires a live writer PDO.');
        }

        // These values are authorization claims. Execute them directly on the pinned
        // writer so they never enter Laravel QueryExecuted events, query logs or Telescope.
        // Keep the same query-boundary checks used by ordinary Laravel SQL.
        $this->connection->assertRlsExecutionBoundary();
        $expression = $local ? 'pg_catalog.set_config(?, ?, true)' : 'pg_catalog.set_config(?, ?, false)';
        $bindings = [];
        foreach ($settings as $name => $value) {
            $bindings[] = $name;
            $bindings[] = $value;
        }
        $statement = $pdo->prepare('SELECT '.implode(', ', array_fill(0, count($settings), $expression)));
        if ($statement === false || ! $statement->execute($bindings)) {
            throw new LogicException('PostgreSQL rejected the RLS context update.');
        }
        // SELECT set_config() returns rows. Drain the result before any subsequent
        // query on the same PDO connection.
        if (! $statement->closeCursor()) {
            throw new LogicException('Could not release the PostgreSQL RLS context statement.');
        }
        $this->connection->assertRlsExecutionBoundary();
        $this->guard->assertPinnedConnection();
    }

    /**
     * @param  array<mixed>  $names
     * @return list<string>
     */
    private function validateNames(array $names): array
    {
        if (! array_is_list($names)) {
            throw new InvalidArgumentException('RLS scope names must be a list.');
        }
        foreach ($names as $name) {
            if (! is_string($name)) {
                throw new InvalidArgumentException('RLS setting names must be strings.');
            }
            SqlNames::setting($name);
            if ($name === TransactionMarker::SETTING) {
                throw new InvalidArgumentException('Reserved RLS ownership setting.');
            }
        }

        return array_values(array_unique($names));
    }

    /**
     * @param  list<string>  $names
     * @return list<string>
     */
    private function validatedScopeNames(array $names): array
    {
        $names = $this->validateNames($names);
        if ($names === []) {
            throw new LogicException('An RLS session scope requires explicit setting names.');
        }

        return $names;
    }

    /** @param list<string> $names */
    private function assertScopeNames(array $names): void
    {
        $scope = $this->guard->scope();
        if ($scope !== null && array_diff($names, $scope->names) !== []) {
            throw new LogicException('RLS setting was not declared by the active scope.');
        }
    }
}
