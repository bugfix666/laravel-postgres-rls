<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Transaction;

use Bugfix666\LaravelPostgresRls\Connection\ConnectionGuard;
use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use Closure;
use Illuminate\Database\Connection;
use LogicException;
use PDO;
use Throwable;

/** @internal Owns callback depth, transaction markers and managed scope unwinding. */
final class TransactionGuard
{
    /** @var list<int> */
    private array $callbackLevels = [];

    private ?PDO $callbackWriter = null;

    private ?string $callbackMarker = null;

    private ?string $callbackFailure = null;

    public function __construct(private readonly Connection $connection) {}

    public function assertMayReconnect(): void
    {
        if ($this->callbackLevels !== []) {
            $this->failCallback('Reconnect is forbidden inside an active transaction callback.');
        }
        ConnectionGuard::assertMayReconnect($this->connection);
    }

    public function assertMayReplacePdo(): void
    {
        if ($this->callbackLevels !== []) {
            $this->failCallback('PDO routing change is forbidden inside an active transaction callback.');
        }
        ConnectionGuard::assertMayReplace($this->connection);
    }

    /**
     * @template T
     *
     * @param  list<string>  $names
     * @param  Closure(): T  $operation
     * @param  (Closure(): void)|null  $cleanup
     * @return T
     */
    public function runScope(array $names, Closure $operation, ?Closure $cleanup): mixed
    {
        $guard = new ConnectionGuard($this->connection);
        $scope = $guard->acquire($names);
        try {
            if ($cleanup !== null) {
                $cleanup();
            }
            $leaked = false;
            try {
                $result = $operation();
            } finally {
                try {
                    $guard->assertPinnedConnection();
                    $guard->assertTransactionState();
                    $scope->completing = true;
                    $level = $this->connection->transactionLevel();
                    $leaked = $level > 0;
                    while ($this->connection->transactionLevel() > 0) {
                        $before = $this->connection->transactionLevel();
                        $this->connection->rollBack();
                        if ($this->connection->transactionLevel() >= $before) {
                            throw new LogicException('RLS scope rollback did not reduce transaction depth.');
                        }
                    }
                    $guard->assertPinnedConnection();
                    $guard->assertTransactionState();
                } catch (Throwable $error) {
                    $this->connection->disconnect();
                    throw $error;
                }
                if ($cleanup !== null) {
                    $cleanup();
                }
            }
            if ($scope->failure !== null) {
                throw new LogicException($scope->failure);
            }
            if ($leaked) {
                throw new LogicException('RLS scope callback returned with an open transaction; it was rolled back.');
            }

            return $result;
        } finally {
            $guard->release($scope);
        }
    }

    /**
     * @template T
     *
     * @param  Closure(): void  $initialize
     * @param  Closure(): T  $operation
     * @return T
     */
    public function runOwned(Closure $initialize, Closure $operation): mixed
    {
        $guard = new ConnectionGuard($this->connection);
        $scope = $guard->scope() ?? throw new LogicException('Missing active RLS scope.');
        $this->connection->beginTransaction();
        $guard->assertPinnedConnection();
        $initialize();
        $scope->marker = TransactionMarker::establish($scope->pdo);
        $result = $operation();
        $guard->assertPinnedConnection();
        $guard->assertTransactionState();
        if ($this->connection->transactionLevel() !== 1) {
            throw new LogicException('RLS transaction callback changed the owned transaction depth.');
        }
        ConnectionGuard::assertBeforeQuery($this->connection);
        $scope->completing = true;
        $this->connection->commit();
        if ($this->connection->transactionLevel() !== 0) {
            throw new LogicException('RLS transaction did not close after commit.');
        }

        return $result;
    }

    public function wrap(Closure $callback): Closure
    {
        // The framework commits via PDO directly, not via commit(). Guard its
        // callback until it returns, then allow Laravel's own completion/retry.
        return function ($connection) use ($callback) {
            $level = $this->connection->transactionLevel();
            $root = $this->callbackLevels === [];
            if ($root && ! ConnectionGuard::ownsTransaction($this->connection)) {
                $pdo = $this->connection->getRawPdo();
                if (! $pdo instanceof PDO || ! $pdo->inTransaction()) {
                    throw new LogicException('Transaction callback requires its original writer transaction.');
                }
                $marker = TransactionMarker::establish($pdo);
                // Delegation is allowed only after a clean callback begins.
                TransactionMarker::assert($pdo, $marker);
                $this->callbackWriter = $pdo;
                $this->callbackMarker = $marker;
            }
            $this->callbackLevels[] = $level;
            try {
                $result = $callback($connection);
                if ($this->connection->transactionLevel() !== $level) {
                    $this->failCallback('Transaction callback changed its transaction depth.');
                }
                // A delegated role may not survive the outer callback.
                $this->assertExecutionBoundary(! $root);

                return $result;
            } finally {
                array_pop($this->callbackLevels);
                if ($root) {
                    $this->callbackWriter = null;
                    $this->callbackMarker = null;
                    $this->callbackFailure = null;
                }
            }
        };
    }

    public function assertExecutionBoundary(bool $allowMigrationRole = true): void
    {
        ConnectionGuard::assertBeforeQuery($this->connection);
        if ($this->callbackFailure !== null) {
            throw new LogicException($this->callbackFailure);
        }
        if ($this->callbackMarker === null) {
            return;
        }
        $pdo = $this->callbackWriter;
        if ($pdo === null || $this->connection->getRawPdo() !== $pdo || ! $pdo->inTransaction() || $this->connection->transactionLevel() < 1) {
            $this->failCallback('Transaction callback lost its original writer transaction.');
        }
        // A separate PDO must never route queries outside the marked transaction.
        foreach ([$this->connection->getRawReadPdo(), $this->connection->getRawDirectPdo()] as $other) {
            if ($other !== null && $other !== $pdo) {
                $this->failCallback('Transaction callback does not support a separate read or direct connection.');
            }
        }
        try {
            [$roles, $login] = $allowMigrationRole ? $this->migrationRolePolicy() : [[], null];
            TransactionMarker::assert($pdo, $this->callbackMarker, migrationRoles: $roles, migrationLogin: $login);
        } catch (LogicException $error) {
            $this->failCallback($error->getMessage());
        }
    }

    /** @return array{list<string>, ?string} */
    private function migrationRolePolicy(): array
    {
        $roles = $this->connection->getConfig('rls_migration_roles');
        $login = $this->connection->getConfig('rls_migration_login');
        if ($roles === null && $login === null) {
            return [[], null];
        }
        if (! $this->connection instanceof GuardedPostgresConnection || $this->connection->usesTransactionPooling()
            || ! is_string($login) || ! is_array($roles) || ! array_is_list($roles) || $roles === [] || count($roles) > 32) {
            throw new LogicException('Invalid RLS migration role policy.');
        }
        try {
            SqlNames::identifier($login);
            foreach ($roles as $role) {
                if (! is_string($role)) {
                    throw new LogicException('Invalid RLS migration role policy.');
                }
                SqlNames::identifier($role);
            }
        } catch (\InvalidArgumentException) {
            throw new LogicException('Invalid RLS migration role policy.');
        }
        if (count(array_unique($roles)) !== count($roles)) {
            throw new LogicException('Invalid RLS migration role policy.');
        }

        return [$roles, $login];
    }

    public function assertMayCompleteCallback(int $toLevel): void
    {
        if ($this->callbackLevels !== [] && $toLevel < $this->callbackLevels[array_key_last($this->callbackLevels)]) {
            throw new LogicException('Only Laravel may complete its active transaction callback.');
        }
    }

    private function failCallback(string $message): never
    {
        $this->callbackFailure ??= $message;
        throw new LogicException($this->callbackFailure);
    }
}
