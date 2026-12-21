<?php

declare(strict_types=1);

// Contract test doubles only. Real framework and PostgreSQL are exercised by Integration/PostgresRlsTest.

namespace Illuminate\Database {
    class Connection
    {
        public int $level = 0;

        public int $executed = 0;

        public array $config = [];

        public array $queries = [];

        public ?string $residual = null;

        public int $rowSecurityOn = 1;

        public string $searchPath = '["public"]';

        public function getConfig($key = null): mixed
        {
            return $this->config[$key] ?? null;
        }

        public int $reconnects = 0;

        public mixed $reader = null;

        public mixed $direct = null;

        public function __construct(public \PDO $pdo) {}

        public function getDriverName(): string
        {
            return 'pgsql';
        }

        public function setPdo($pdo)
        {
            $this->pdo = $pdo;
            $this->level = 0;

            return $this;
        }

        public function setReadPdo($pdo)
        {
            $this->reader = $pdo;

            return $this;
        }

        public function setDirectPdo($pdo)
        {
            $this->direct = $pdo;

            return $this;
        }

        public function getRawPdo(): mixed
        {
            return $this->pdo;
        }

        public function getPdo()
        {
            return $this->pdo;
        }

        public function getRawReadPdo(): mixed
        {
            return $this->reader;
        }

        public function getRawDirectPdo(): mixed
        {
            return $this->direct;
        }

        public function transactionLevel(): int
        {
            return $this->level;
        }

        public function selectOne($query, $bindings = [], $read = true): mixed
        {
            return $this->runQueryCallback($query, $bindings, function ($query, $bindings) {
                $this->executed++;
                $this->queries[] = [$query, $bindings, $this->level];
                if (str_contains($query, 'nullif(pg_catalog.current_setting')) {
                    return (object) ['value' => $this->residual];
                }
                if (str_contains($query, 'same_role')) {
                    return (object) [
                        'same_role' => 1,
                        'row_security_on' => $this->rowSecurityOn,
                        'no_temp_schema' => 1,
                        'no_temp_privilege' => 1,
                        'search_path' => $this->searchPath,
                    ];
                }

                return (object) ['ok' => true];
            });
        }

        protected function runQueryCallback($query, $bindings, \Closure $callback)
        {
            return $callback($query, $bindings);
        }

        public function beginTransaction()
        {
            if ($this->level === 0) {
                $this->pdo->beginTransaction();
            } $this->level++;
        }

        public function commit()
        {
            if ($this->level === 1) {
                $this->pdo->commit();
            } $this->level--;
        }

        public function rollBack($toLevel = null)
        {
            $toLevel ??= $this->level - 1;
            if ($toLevel === 0 && $this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            } $this->level = $toLevel;
        }

        public function transaction(\Closure $callback, $attempts = 1)
        {
            $this->beginTransaction();
            try {
                $value = $callback($this);
            } catch (\Throwable $e) {
                $this->rollBack();
                throw $e;
            } if ($this->level === 1) {
                $this->pdo->commit();
            } $this->level--;

            return $value;
        }

        public function reconnect()
        {
            $this->reconnects++;

            return true;
        }

        public function disconnect()
        {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            } $this->level = 0;
        }
    }
    class PostgresConnection extends Connection {}
}

namespace {
    use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
    use Bugfix666\LaravelPostgresRls\Context\Identity;
    use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
    use Bugfix666\LaravelPostgresRls\Context\RlsContext;
    use Illuminate\Database\PostgresConnection;

    spl_autoload_register(static function (string $class): void {
        $prefix = 'Bugfix666\\LaravelPostgresRls\\';
        if (str_starts_with($class, $prefix)) {
            require __DIR__.'/../../src/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
        }
    });
    final class MarkerStatement extends PDOStatement
    {
        public function __construct(private array $row = []) {}

        public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = PDO::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
        {
            return $this->row;
        }

        public function fetchColumn(int $column = 0): mixed
        {
            return array_values($this->row)[$column] ?? false;
        }

        public function execute(?array $params = null): bool
        {
            return true;
        }

        public function closeCursor(): bool
        {
            return true;
        }
    }
    final class MemoryPdo extends PDO
    {
        public bool $active = false;

        public ?string $marker = null;

        public int $rowSecurityOn = 1;

        public string $searchPath = '["public"]';

        public function __construct() {}

        public function getAttribute(int $attribute): mixed
        {
            return false;
        }

        public function inTransaction(): bool
        {
            return $this->active;
        }

        public function beginTransaction(): bool
        {
            $this->active = true;
            $this->marker = null;

            return true;
        }

        public function commit(): bool
        {
            $this->active = false;
            $this->marker = null;

            return true;
        }

        public function rollBack(): bool
        {
            return $this->commit();
        }

        public function exec(string $statement): int|false
        {
            if (! $this->active || ! preg_match("/scope_token', '([a-f0-9]{64})', true/", $statement, $match)) {
                return false;
            }
            $this->marker = $match[1];

            return 1;
        }

        public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
        {
            return new MarkerStatement([
                'marker' => $this->marker,
                'same_role' => 1,
                'row_security_on' => $this->rowSecurityOn,
                'no_temp_schema' => 1,
                'no_temp_privilege' => 1,
                'search_path' => $this->searchPath,
            ]);
        }

        public function prepare(string $query, array $options = []): PDOStatement|false
        {
            return new MarkerStatement;
        }
    }
    $count = 0;
    function check(bool $ok, string $label): void
    {
        global $count;
        if (! $ok) {
            throw new RuntimeException($label);
        } $count++;
    }
    function rejects(Closure $f, string $message): void
    {
        try {
            $f();
        } catch (LogicException|InvalidArgumentException $e) {
            check(str_contains($e->getMessage(), $message), $e->getMessage());

            return;
        }
        throw new RuntimeException('Unexpected success: '.$message);
    }
    $db = new GuardedPostgresConnection(new MemoryPdo);
    $context = new RlsContext($db);
    $settings = ['test.tenant' => 'a'];
    rejects(fn () => (new RlsContext(new PostgresConnection(new MemoryPdo)))->transaction($settings, fn () => null), 'GuardedPostgresConnection');
    rejects(fn () => $context->transaction(['laravel_rls.scope_token' => 'x'], fn () => null), 'Reserved');
    $db->direct = new MemoryPdo;
    rejects(fn () => $context->transaction($settings, fn () => null), 'direct');
    $db->direct = null;
    $db->reader = new MemoryPdo;
    rejects(fn () => $context->transaction($settings, fn () => null), 'read/write');
    $db->reader = null;
    check($context->transaction($settings, function () use ($db, $context): int {
        check($db->level === 1 && $db->pdo->marker !== null, 'owned marker established');
        $before = $db->executed;
        rejects(fn () => $db->commit(), 'Only the RLS scope');
        rejects(fn () => $db->rollBack(), 'Only the RLS scope');
        rejects(fn () => $context->setSession('test.tenant', 'b'), 'Session settings');
        rejects(fn () => $context->clear(['test.tenant']), 'Session cleanup');
        check($db->executed === $before && $db->reconnects === 0, 'denied operations had no effect');
        check($db->transaction(fn () => $db->selectOne('SELECT 1')->ok), 'nested savepoint');
        $db->beginTransaction();
        $db->rollBack();
        check($db->level === 1, 'nested rollback');

        return 42;
    }) === 42, 'owned transaction result');
    check($db->level === 0 && $db->pdo->marker === null, 'owned transaction cleared');
    rejects(fn () => $context->transaction($settings, function () use ($db): void {
        $db->pdo->commit();
        $db->pdo->beginTransaction();
        $before = $db->executed;
        rejects(fn () => $db->selectOne('SELECT protected'), 'marker changed');
        check($db->executed === $before, 'no protected query after raw reopen');
    }), 'marker changed');
    check($db->level === 0, 'reopened transaction rolled back');
    rejects(fn () => $context->transaction($settings, function () use ($db): void {
        $db->pdo->marker = 'wrong';
    }), 'marker changed');
    check($db->level === 0, 'marker drift rolled back');
    rejects(fn () => $context->setSession('test.tenant', 'a'), 'active isolated');
    $context->runIsolatedSession(['test.tenant'], function () use ($db, $context): void {
        $context->setSession('test.tenant', 'a');
        $other = new GuardedPostgresConnection($db->pdo);
        rejects(fn () => $other->selectOne('SELECT protected'), 'different active');
        $other = new GuardedPostgresConnection(new MemoryPdo);
        $other->reader = $db->pdo;
        rejects(fn () => $other->selectOne('SELECT protected'), 'different active');
        $other->reader = null;
        $other->direct = $db->pdo;
        rejects(fn () => $other->selectOne('SELECT protected'), 'different active');
        $before = $db->executed;
        check($db->executed === $before, 'query blocked before execution');
    });
    rejects(fn () => $context->runIsolatedSession(['test.tenant'], function () use ($db): void {
        rejects(fn () => $db->reconnect(), 'Reconnect');
        rejects(fn () => $db->selectOne('SELECT protected'), 'Reconnect');
    }), 'Reconnect');
    rejects(fn () => $context->runIsolatedSession(['test.tenant'], function () use ($db): void {
        $db->direct = new MemoryPdo;
        rejects(fn () => $db->selectOne('SELECT protected'), 'direct');
        $db->direct = null;
    }), 'direct');
    $db->beginTransaction();
    rejects(fn () => $context->runIsolatedSession(['test.tenant'], fn () => null), 'no existing transaction');
    check($db->level === 1, 'caller-owned transaction preserved');
    $db->rollBack();
    check($db->reconnect() === true && $db->reconnects === 1, 'reconnect outside scope allowed');
    check($context->transactionFor(new IdentityResolver(fn () => new Identity($settings)), 'reference', fn () => 99) === 99, 'new scope after errors');
    check($db->transaction(function () use ($db, $context): int {
        $context->setLocal('test.tenant', 'a');
        rejects(fn () => $db->commit(), 'Only Laravel');
        rejects(fn () => $db->rollBack(), 'Only Laravel');
        check($db->transaction(fn () => $db->selectOne('SELECT 1')->ok), 'ordinary nested callback');

        return 12;
    }) === 12, 'ordinary guarded transaction');
    rejects(fn () => $db->transaction(function () use ($db): void {
        $db->pdo->commit();
        $db->pdo->beginTransaction();
        $before = $db->executed;
        rejects(fn () => $db->selectOne('SELECT protected'), 'marker changed');
        check($db->executed === $before, 'ordinary callback blocks query after reopen');
    }), 'marker changed');
    check($db->level === 0, 'ordinary callback rollback');
    rejects(fn () => $db->transaction(function () use ($db): void {
        rejects(fn () => $db->reconnect(), 'Reconnect');
        rejects(fn () => $db->selectOne('SELECT protected'), 'Reconnect');
    }), 'Reconnect');
    check($db->transaction(fn () => 11) === 11, 'ordinary callback recovers');
    foreach (['setPdo', 'setReadPdo', 'setDirectPdo'] as $method) {
        rejects(fn () => $context->runIsolatedSession(['test.tenant'], function () use ($db, $method): void {
            rejects(fn () => $db->{$method}(new MemoryPdo), 'PDO routing change');
            rejects(fn () => $db->selectOne('SELECT protected'), 'PDO routing change');
        }), 'PDO routing change');
        rejects(fn () => $db->transaction(function () use ($db, $method): void {
            rejects(fn () => $db->{$method}(new MemoryPdo), 'PDO routing change');
        }), 'PDO routing change');
    }
    $context->runIsolatedSession(['test.tenant'], function () use ($db, $context): void {
        $db->transaction(function () use ($context): void {
            rejects(fn () => $context->setSession('test.tenant', 'a'), 'outside a transaction');
        });
    });
    // A Laravel transaction level without a live physical writer is not a
    // transaction-local context. Do not let a local write resolve/reconnect PDO.
    $missing = new class(new MemoryPdo) extends GuardedPostgresConnection
    {
        public function getRawPdo(): mixed
        {
            return null;
        }

        public function getPdo(): PDO
        {
            throw new RuntimeException('Unexpected lazy PDO resolution');
        }
    };
    $missing->level = 1;
    rejects(fn () => (new RlsContext($missing))->setLocal('test.tenant', 'a'), 'live writer PDO');
    rejects(fn () => (new RlsContext($missing))->clear(['test.tenant']), 'live writer PDO');
    check($missing->executed === 0 && $missing->reconnects === 0, 'missing writer performs no SQL or reconnect');
    $mismatch = new GuardedPostgresConnection(new MemoryPdo);
    $mismatch->level = 1;
    rejects(fn () => (new RlsContext($mismatch))->setLocal('test.tenant', 'a'), 'transaction states disagree');
    rejects(fn () => (new RlsContext($mismatch))->clear(['test.tenant']), 'transaction states disagree');
    check($mismatch->executed === 0, 'mismatched transaction performs no SQL');
    $pool = new GuardedPostgresConnection(new MemoryPdo);
    $pool->config = ['rls_pooling' => 'transaction', 'rls_settings' => ['test.tenant', 'test.actor'], 'rls_search_path' => ['public']];
    $pooledContext = new RlsContext($pool);
    $claims = ['test.actor' => 'user', 'test.tenant' => 'a'];
    rejects(fn () => $pool->selectOne('SELECT protected'), 'explicit RLS transaction');
    rejects(fn () => $pool->transaction(fn () => null), 'explicit RLS transaction');
    rejects(fn () => $pooledContext->transaction($settings, fn () => null), 'all declared');
    rejects(fn () => $pooledContext->transaction($claims + ['test.extra' => 'x'], fn () => null), 'all declared');
    rejects(fn () => $pooledContext->runIsolatedSession(['test.tenant'], fn () => null), 'Session RLS operations');
    rejects(fn () => $pooledContext->clear(['test.tenant']), 'Session RLS operations');
    rejects(fn () => $pooledContext->setSession('test.tenant', 'a'), 'Session RLS operations');
    check($pool->queries === [] && $pool->level === 0, 'denials execute no SQL');
    check($pooledContext->transaction($claims, function () use ($pool, $pooledContext) {
        rejects(fn () => $pooledContext->clear(['test.tenant']), 'Session RLS operations');
        rejects(fn () => $pooledContext->setLocal('test.extra', 'x'), 'not declared');
        rejects(fn () => $pool->commit(), 'Only the RLS scope');

        return $pool->transaction(fn () => $pool->selectOne('SELECT protected')->ok);
    }), 'pooled owned transaction');
    check($pool->level === 0, 'pooled commit closed');
    foreach ($pool->queries as [$query, $bindings, $level]) {
        check($level > 0 && ! str_contains($query, 'set_config('), 'no session GUC or outside SQL');
    }
    $pool->residual = 'unexpected';
    rejects(fn () => $pooledContext->transaction($claims, fn () => throw new RuntimeException('called')), 'residual');
    check($pool->level === 0, 'contaminated transaction rolled back');
    $pool->residual = null;
    $pool->rowSecurityOn = 0;
    $pool->pdo->rowSecurityOn = 0;
    rejects(fn () => $pooledContext->transaction($claims, fn () => throw new RuntimeException('called')), 'backend session state is not clean');
    check($pool->level === 0, 'row_security-off pooled transaction rolled back');
    $pool->rowSecurityOn = 1;
    $pool->pdo->rowSecurityOn = 1;
    $pool->searchPath = '[]';
    rejects(fn () => $pooledContext->transaction($claims, fn () => throw new RuntimeException('called')), 'search_path');
    check($pool->level === 0, 'unexpected pooled search_path rolled back');
    $pool->searchPath = '["public"]';
    rejects(fn () => $pooledContext->transaction($claims, function () use ($pool): void {
        $pool->pdo->commit();
        $pool->pdo->beginTransaction();
        $pool->selectOne('SELECT protected');
    }), 'marker changed');
    check($pool->level === 0, 'replaced pooled transaction rolled back');
    check($pooledContext->transaction($claims, fn () => 10) === 10, 'next pooled transaction succeeds');
    rejects(fn () => $pooledContext->transaction($claims, function () use ($pool): void {
        $pool->pdo->searchPath = '[]';
    }), 'search_path state changed');
    $pool->pdo->searchPath = '["public"]';
    check($pooledContext->transaction($claims, fn () => 11) === 11, 'pool succeeds after search_path restoration');
    $pool->config['rls_settings'] = ['test.tenant', 'test.tenant'];
    rejects(fn () => $pooledContext->transaction($settings, fn () => null), 'Duplicate');
    $pool->config['rls_settings'] = ['test.tenant', 'test.actor'];
    $pool->config['rls_search_path'] = ['public', 'public'];
    rejects(fn () => $pool->poolingSearchPath(), 'Duplicate');
    $pool->config['rls_search_path'] = ['pg_catalog'];
    rejects(fn () => $pool->poolingSearchPath(), 'Invalid');
    $pool->config['rls_search_path'] = ['public'];
    foreach (['isolation_level', 'timezone', 'search_path', 'schema', 'synchronous_commit', 'server_options'] as $key) {
        $pool->config[$key] = 'unsafe-session-config';
        rejects(fn () => $pooledContext->transaction($claims, fn () => null), 'forbidden in transaction pooling');
        unset($pool->config[$key]);
    }
    $pool->config['rls_pooling'] = 'statement';
    rejects(fn () => $pool->selectOne('SELECT protected'), 'Unsupported');
    echo "$count scope guard contract checks passed (test doubles only).\n";
}
