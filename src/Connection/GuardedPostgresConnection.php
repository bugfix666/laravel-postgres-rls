<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Connection;

use Bugfix666\LaravelPostgresRls\Integration\BlueprintIntegration;
use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use Bugfix666\LaravelPostgresRls\Transaction\TransactionGuard;
use Bugfix666\LaravelPostgresRls\Transaction\TransactionMarker;
use Closure;
use Illuminate\Database\PostgresConnection;
use LogicException;
use PDO;

/** Laravel's normal PostgreSQL connection, with fail-closed RLS and transaction boundaries. */
class GuardedPostgresConnection extends PostgresConnection
{
    private ?TransactionGuard $transactionGuard = null;

    private function guard(): TransactionGuard
    {
        return $this->transactionGuard ??= new TransactionGuard($this);
    }

    public function getSchemaBuilder()
    {
        return BlueprintIntegration::install(parent::getSchemaBuilder());
    }

    /** @return PDO */
    public function getPdo()
    {
        $pdo = parent::getPdo();
        ConnectionGuard::assertResolvedPdo($this, $pdo);

        return $pdo;
    }

    /** @return PDO */
    public function getReadPdo()
    {
        $pdo = parent::getReadPdo();
        ConnectionGuard::assertResolvedPdo($this, $pdo);

        return $pdo;
    }

    /** @return PDO */
    public function getDirectPdo()
    {
        $pdo = parent::getDirectPdo();
        ConnectionGuard::assertResolvedPdo($this, $pdo);

        return $pdo;
    }

    /** Execute a package-owned PDO statement through the same guard as Laravel queries. */
    public function assertRlsExecutionBoundary(): void
    {
        $this->guard()->assertExecutionBoundary();
        $pdo = $this->getRawPdo();
        if (! $pdo instanceof PDO) {
            throw new LogicException('RLS context requires a live writer PDO.');
        }
        ConnectionGuard::assertRlsSessionSafety($pdo);
    }

    /** Explicit deployment contract, never inferred from a PDO identity. */
    public function usesTransactionPooling(): bool
    {
        $mode = $this->getConfig('rls_pooling') ?? 'session';
        if (! is_string($mode) || PoolingMode::tryFrom($mode) === null) {
            throw new LogicException('Unsupported RLS pooling mode.');
        }

        if ($mode === PoolingMode::Transaction->value) {
            // Laravel's connector issues these session SET commands before our
            // query boundary exists. Configure them as database/role defaults instead.
            foreach (['isolation_level', 'timezone', 'search_path', 'schema', 'synchronous_commit'] as $key) {
                if ($this->getConfig($key) !== null) {
                    throw new LogicException('Session connector configuration is forbidden in transaction pooling: '.$key);
                }
            }
            if (! empty($this->getConfig('server_options'))) {
                throw new LogicException('Server options are forbidden in transaction pooling.');
            }
        }

        return $mode === PoolingMode::Transaction->value;
    }

    /** @return list<string> */
    public function poolingSearchPath(): array
    {
        $schemas = $this->getConfig('rls_search_path');
        if (! is_array($schemas) || ! array_is_list($schemas) || $schemas === []) {
            throw new LogicException('Transaction pooling requires a nonempty rls_search_path list.');
        }

        foreach ($schemas as $schema) {
            if (! is_string($schema) || str_starts_with($schema, 'pg_') || $schema === 'information_schema') {
                throw new LogicException('Invalid transaction pooling search_path schema.');
            }
            SqlNames::identifier($schema);
        }

        if (count(array_unique($schemas, SORT_STRING)) !== count($schemas)) {
            throw new LogicException('Duplicate transaction pooling search_path schemas.');
        }

        return $schemas;
    }

    /** @return list<string> */
    public function poolingSettingNames(): array
    {
        $names = $this->getConfig('rls_settings');
        if (! is_array($names) || ! array_is_list($names) || $names === []) {
            throw new LogicException('Transaction pooling requires a nonempty rls_settings list.');
        }
        foreach ($names as $name) {
            if (! is_string($name) || $name === TransactionMarker::SETTING) {
                throw new LogicException('Invalid transaction pooling RLS setting.');
            }
            SqlNames::setting($name);
        }
        if (count(array_unique($names)) !== count($names)) {
            throw new LogicException('Duplicate transaction pooling RLS settings.');
        }

        return $names;
    }

    protected function runQueryCallback($query, $bindings, Closure $callback)
    {
        $this->guard()->assertExecutionBoundary();

        return parent::runQueryCallback($query, $bindings, $callback);
    }

    public function reconnect()
    {
        $this->guard()->assertMayReconnect();

        return parent::reconnect();
    }

    public function setPdo($pdo)
    {
        // Laravel uses null setters to dispose a failed connection. Disposal is allowed;
        // a new writer must not be attached until the scope/callback has unwound.
        if ($pdo !== null) {
            $this->guard()->assertMayReplacePdo();
        }

        return parent::setPdo($pdo);
    }

    public function setReadPdo($pdo)
    {
        if ($pdo !== null) {
            $this->guard()->assertMayReplacePdo();
        }

        return parent::setReadPdo($pdo);
    }

    public function setDirectPdo($pdo)
    {
        if ($pdo !== null) {
            $this->guard()->assertMayReplacePdo();
        }

        return parent::setDirectPdo($pdo);
    }

    public function beginTransaction()
    {
        $this->guard()->assertExecutionBoundary();
        parent::beginTransaction();
    }

    public function commit()
    {
        $this->guard()->assertMayCompleteCallback($this->transactionLevel() - 1);
        ConnectionGuard::assertMayComplete($this, $this->transactionLevel() - 1);
        $this->guard()->assertExecutionBoundary();
        parent::commit();
    }

    public function rollBack($toLevel = null)
    {
        $level = $toLevel ?? $this->transactionLevel() - 1;
        $this->guard()->assertMayCompleteCallback($level);
        ConnectionGuard::assertMayComplete($this, $level);
        // Do not probe a failed PostgreSQL transaction before rolling it back.
        parent::rollBack($toLevel);
    }

    public function transaction(Closure $callback, $attempts = 1)
    {
        return parent::transaction($this->guard()->wrap($callback), $attempts);
    }
}
