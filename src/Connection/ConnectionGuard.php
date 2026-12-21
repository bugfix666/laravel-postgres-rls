<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Connection;

use Bugfix666\LaravelPostgresRls\Transaction\TransactionMarker;
use Illuminate\Database\Connection;
use LogicException;
use PDO;
use WeakMap;

/** @internal Owns the connection/PDO registry and checks the physical execution boundary. */
final class ConnectionGuard
{
    /** @var WeakMap<Connection, ScopeState>|null */
    private static ?WeakMap $activeScopes = null;

    /** @var WeakMap<PDO, true>|null */
    private static ?WeakMap $activeWriters = null;

    /** @internal Reuse the scope marker in nested Laravel transaction callbacks. */
    public static function ownsTransaction(Connection $connection): bool
    {
        $scope = self::$activeScopes[$connection] ?? null;

        return $scope !== null && $scope->marker !== null && ! $scope->completing;
    }

    /** @internal Called at the last Laravel query boundary (including retry). */
    public static function assertBeforeQuery(Connection $connection): void
    {
        $scope = self::$activeScopes[$connection] ?? null;
        if ($scope === null) {
            if ($connection instanceof GuardedPostgresConnection && $connection->usesTransactionPooling()) {
                throw new LogicException('Transaction pooling requires an explicit RLS transaction scope.');
            }
            foreach ([$connection->getRawPdo(), $connection->getRawReadPdo(), $connection->getRawDirectPdo()] as $pdo) {
                if ($pdo instanceof PDO && isset(self::$activeWriters[$pdo])) {
                    throw new LogicException('Writer PDO is owned by a different active RLS scope.');
                }
            }

            return;
        }
        $context = new self($connection);
        if ($scope->failure !== null && ! $scope->completing) {
            throw new LogicException($scope->failure);
        }
        try {
            $context->assertPinnedConnection();
            $context->assertTransactionState();
            if ($scope->marker !== null && ! $scope->completing) {
                $context->assertOwnedTransaction($scope->pdo, $scope->marker);
            }
        } catch (LogicException $error) {
            $scope->failure ??= $error->getMessage();
            self::$activeScopes[$connection] = $scope;
            throw $error;
        }
    }

    /** @internal Never retry a query on a new session with missing claims. */
    public static function assertMayReconnect(Connection $connection): void
    {
        $scope = self::$activeScopes[$connection] ?? null;
        if ($scope !== null) {
            $scope->failure ??= 'Reconnect is forbidden inside an active RLS scope.';
            self::$activeScopes[$connection] = $scope;
            throw new LogicException($scope->failure);
        }
    }

    /** @internal Reject manager-driven PDO replacement, even without calling reconnect(). */
    public static function assertMayReplace(Connection $connection): void
    {
        $scope = self::$activeScopes[$connection] ?? null;
        if ($scope !== null) {
            $scope->failure ??= 'PDO routing change is forbidden inside an active RLS scope.';
            self::$activeScopes[$connection] = $scope;
            throw new LogicException($scope->failure);
        }
    }

    /** @internal Protect the transaction owned by transaction(). Nested savepoints remain available. */
    public static function assertMayComplete(Connection $connection, int $toLevel): void
    {
        $scope = self::$activeScopes[$connection] ?? null;
        if ($scope !== null && ! $scope->completing && $scope->marker !== null && $toLevel < 1) {
            throw new LogicException('Only the RLS scope may complete its owned transaction.');
        }
    }

    private function assertOwnedTransaction(PDO $pdo, string $marker): void
    {
        if (! $pdo->inTransaction() || $this->connection->transactionLevel() < 1) {
            throw new LogicException('RLS owned transaction was closed.');
        }
        TransactionMarker::assert($pdo, $marker);
    }

    public function __construct(private readonly Connection $connection) {}

    public function scope(): ?ScopeState
    {
        return self::$activeScopes[$this->connection] ?? null;
    }

    /**
     * Validate the result at the PDO boundary.
     *
     * Laravel's connection contract declares getPdo() as returning PDO, but test doubles
     * and custom connection implementations can still violate that contract at runtime.
     * Keep the check in a mixed-typed boundary so PHPStan validates the guard itself
     * without pretending that a broken implementation is impossible.
     */
    private static function requireLiveWriterPdo(mixed $pdo): PDO
    {
        if (! $pdo instanceof PDO) {
            throw new LogicException('RLS scope requires a live writer PDO; resolve a fresh connection outside the scope.');
        }

        return $pdo;
    }

    /** @param list<string> $names */
    public function acquire(array $names): ScopeState
    {
        $active = self::$activeScopes ??= new WeakMap;
        if (isset($active[$this->connection])) {
            throw new LogicException('Overlapping RLS session scopes are not supported.');
        }
        if ($this->connection->transactionLevel() !== 0) {
            throw new LogicException('RLS session scope requires no existing transaction.');
        }
        // getPdo() resolves a lazy writer connection. Validate its runtime result
        // before using it as a WeakMap key or accessing physical connection attributes.
        $pdo = self::requireLiveWriterPdo($this->connection->getPdo());
        $writers = self::$activeWriters ??= new WeakMap;
        if (isset($writers[$pdo])) {
            throw new LogicException('Overlapping RLS scopes on the same writer PDO are not supported.');
        }
        if ($pdo->getAttribute(PDO::ATTR_PERSISTENT)) {
            throw new LogicException('RLS scopes require non-persistent PDO connections.');
        }
        $this->assertTransactionState();
        $this->rejectReadSplit();
        $scope = new ScopeState($pdo, $names);
        $active[$this->connection] = $scope;
        $writers[$pdo] = true;

        return $scope;
    }

    public function release(ScopeState $scope): void
    {
        if ($this->scope() !== $scope) {
            throw new LogicException('Cannot release a different RLS scope.');
        }
        unset(self::$activeScopes[$this->connection], self::$activeWriters[$scope->pdo]);
    }

    public function assertPinnedConnection(): void
    {
        $scope = self::$activeScopes[$this->connection] ?? null;
        $pdo = $this->connection->getRawPdo();
        if ($scope !== null && $pdo !== $scope->pdo) {
            throw new LogicException('RLS scope writer connection changed.');
        }
        if ($scope === null && $pdo instanceof PDO && isset(self::$activeWriters[$pdo])) {
            throw new LogicException('Writer PDO is owned by a different active RLS scope.');
        }
        $this->rejectReadSplit();
    }

    public function assertTransactionState(): void
    {
        $pdo = $this->connection->getRawPdo();
        $active = $this->connection->transactionLevel() > 0;
        // An active Laravel transaction must already have a physical writer.
        // Never allow a local GUC write to lazily resolve another connection.
        if ($active && ! $pdo instanceof PDO) {
            throw new LogicException('An active RLS transaction requires a live writer PDO.');
        }
        if ($pdo instanceof PDO && $pdo->inTransaction() !== $active) {
            throw new LogicException('Laravel and PostgreSQL transaction states disagree.');
        }
    }

    public function rejectReadSplit(): void
    {
        $reader = $this->connection->getRawReadPdo();
        if ($reader !== null && $reader !== $this->connection->getRawPdo()) {
            throw new LogicException('RLS context does not support read/write split connections.');
        }
        $direct = $this->connection->getRawDirectPdo();
        if ($direct !== null && $direct !== $this->connection->getRawPdo()) {
            throw new LogicException('RLS context does not support separate direct connections.');
        }
    }

    public function requirePostgres(): void
    {
        if ($this->connection->getDriverName() !== 'pgsql') {
            throw new LogicException('PostgreSQL is required for RLS context.');
        }
        if (! $this->connection instanceof GuardedPostgresConnection) {
            throw new LogicException('RLS context requires GuardedPostgresConnection. Register the package connection resolver before resolving connections.');
        }
        $this->rejectReadSplit();
    }
}
