<?php

declare(strict_types=1);

use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Context\RlsContext;
use Composer\InstalledVersions;
use Illuminate\Database\PostgresConnection;
use Pdo\Pgsql;

// Native microbenchmark only. No DDL, real tenant IDs or writes; never target
// production. The comparison measures this package's overhead, not tpetry.
try {
    if ($argc > 2 || ($argc === 2 && ! preg_match('/\A[1-9][0-9]{0,2}\z/', $argv[1]))) {
        throw new InvalidArgumentException('Usage: php tools/benchmark.php [10..200 samples]');
    }
    $samples = (int) ($argv[1] ?? 30);
    if ($samples < 10 || $samples > 200) {
        throw new InvalidArgumentException('Use 10..200 samples.');
    }
    $dsn = getenv('RLS_TEST_DSN');
    $db = getenv('RLS_TEST_DATABASE');
    $user = getenv('RLS_TEST_APP_USER');
    $password = getenv('RLS_TEST_APP_PASSWORD');
    if (! is_string($dsn) || ! str_starts_with($dsn, 'pgsql:') || ! is_string($db) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $db)
        || ! is_string($user) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $user) || ! is_string($password)) {
        throw new InvalidArgumentException('Disposable test database and restricted credentials required.');
    }
    if (! in_array('pgsql', PDO::getAvailableDrivers(), true) || ! is_file(__DIR__.'/../vendor/autoload.php')) {
        throw new RuntimeException('Install package dependencies and PDO PostgreSQL first.');
    }
    require __DIR__.'/../vendor/autoload.php';
    $newPdo = static function (?string $poolDsn = null) use ($dsn, $db, $user, $password): PDO {
        $pdo = new PDO($poolDsn ?? $dsn, $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_PERSISTENT => false]);
        if ($poolDsn !== null) {
            $pdo->setAttribute(Pgsql::ATTR_DISABLE_PREPARES, true);
        }
        $row = $pdo->query('SELECT current_database() AS db, current_user AS role, (current_user = session_user AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole)::int AS safe FROM pg_catalog.pg_roles WHERE rolname=current_user')->fetch(PDO::FETCH_ASSOC);
        if ($row === false || $row['db'] !== $db || $row['role'] !== $user || (int) $row['safe'] !== 1) {
            throw new RuntimeException('Unexpected benchmark database or role.');
        }

        return $pdo;
    };
    $plain = new PostgresConnection($newPdo(), $db, '', ['driver' => 'pgsql']);
    $guarded = new GuardedPostgresConnection($newPdo(), $db, '', ['driver' => 'pgsql']);
    $context = new RlsContext($guarded);
    $setting = 'rls_benchmark.tenant';
    $value = 'synthetic';
    $queries = static function (PostgresConnection $connection, int $count) use ($setting, $value): void {
        for ($i = 0; $i < $count; $i++) {
            $row = $connection->selectOne('SELECT pg_catalog.current_setting(?, true) AS value', [$setting], false);
            if ($row === null || $row->value !== $value) {
                throw new RuntimeException('Incorrect benchmark context.');
            }
        }
    };
    $local = static function (PostgresConnection $connection, int $count) use ($queries, $setting, $value): void {
        $connection->transaction(function () use ($connection, $count, $queries, $setting, $value): void {
            $connection->selectOne('SELECT pg_catalog.set_config(?, ?, true)', [$setting, $value], false);
            $queries($connection, $count);
        });
    };
    $cases = [
        'laravel_local' => static fn (int $n) => $local($plain, $n),
        'guarded_local' => static fn (int $n) => $local($guarded, $n),
        'managed_rls_scope' => static fn (int $n) => $context->transaction([$setting => $value], static fn () => $queries($guarded, $n)),
    ];
    $poolDsn = getenv('RLS_TEST_POOL_DSN');
    if ($poolDsn !== false) {
        if (! str_starts_with($poolDsn, 'pgsql:') || $poolDsn === $dsn) {
            throw new InvalidArgumentException('Use a distinct disposable PgBouncer endpoint.');
        }
        $pooled = new GuardedPostgresConnection($newPdo($poolDsn), $db, '', ['driver' => 'pgsql', 'rls_pooling' => 'transaction', 'rls_settings' => [$setting], 'rls_search_path' => ['public']]);
        $pooledContext = new RlsContext($pooled);
        $cases['pgbouncer_transaction_only'] = static fn (int $n) => $pooledContext->transaction([$setting => $value], static fn () => $queries($pooled, $n));
    }
    $results = [];
    foreach ([0, 1, 10] as $n) {
        $measurements = array_fill_keys(array_keys($cases), []);
        $names = array_keys($cases);
        // Rotate order to reduce systematic first/last timing bias. Warm all cases.
        for ($i = -5; $i < $samples; $i++) {
            for ($offset = 0, $offsetMax = count($names); $offset < $offsetMax; $offset++) {
                $name = $names[(($i + 6) + $offset) % count($names)];
                $start = hrtime(true);
                $cases[$name]($n);
                $elapsed = hrtime(true) - $start;
                if ($i >= 0) {
                    $measurements[$name][] = $elapsed;
                }
            }
        }
        foreach ($measurements as $name => $values) {
            sort($values, SORT_NUMERIC);
            $results[] = ['queries' => $n, 'case' => $name, 'samples' => $samples,
                'median_ns' => $values[(int) ceil($samples * 0.5) - 1],
                'p95_ns' => $values[(int) ceil($samples * 0.95) - 1], 'min_ns' => $values[0]];
        }
        foreach ([$plain, $guarded] as $connection) {
            $row = $connection->selectOne('SELECT pg_catalog.current_setting(?, true) AS value', [$setting], false);
            if ($connection->transactionLevel() !== 0 || ! in_array($row->value ?? null, [null, ''], true)) {
                throw new RuntimeException('Benchmark left an active context.');
            }
        }
    }
    echo json_encode(['benchmark' => 'rls-scope-overhead.v1', 'php' => PHP_VERSION,
        'postgres_version' => $plain->selectOne('SHOW server_version', [], false)->server_version,
        'laravel_database_version' => InstalledVersions::getPrettyVersion('illuminate/database'),
        'workload' => 'Synthetic current_setting reads; no table workload, no concurrent clients',
        'results' => $results], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR)."\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Benchmark failed ('.get_class($error).'): '.$error->getMessage()."\n");
    exit(1);
}
