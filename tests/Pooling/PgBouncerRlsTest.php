<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Pooling;

use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Context\RlsContext;
use LogicException;
use PDO;
use Pdo\Pgsql;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/** Requires a dedicated one-backend transaction pool, not a production endpoint. */
final class PgBouncerRlsTest extends TestCase
{
    public function test_two_clients_share_one_backend_without_claim_leakage(): void
    {
        $database = getenv('RLS_TEST_DATABASE');
        $directDsn = getenv('RLS_TEST_DSN');
        $poolDsn = getenv('RLS_TEST_POOL_DSN');
        $ownerUser = getenv('RLS_TEST_OWNER_USER');
        $appUser = getenv('RLS_TEST_APP_USER');
        $ownerPass = getenv('RLS_TEST_OWNER_PASSWORD');
        $appPass = getenv('RLS_TEST_APP_PASSWORD');
        if (! is_string($database) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $database)
            || ! is_string($directDsn) || ! str_starts_with($directDsn, 'pgsql:')
            || ! is_string($poolDsn) || ! str_starts_with($poolDsn, 'pgsql:') || $poolDsn === $directDsn
            || ! is_string($ownerUser) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $ownerUser)
            || ! is_string($appUser) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $appUser) || $appUser === $ownerUser
            || ! is_string($ownerPass) || ! is_string($appPass)) {
            self::fail('Provide disposable direct and PgBouncer endpoints and distinct restricted roles.');
        }
        $options = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_PERSISTENT => false];
        $owner = new PDO($directDsn, $ownerUser, $ownerPass, $options);
        $identity = $owner->query('SELECT current_database() AS db, current_user AS role, (NOT rolsuper AND NOT rolbypassrls)::int AS safe FROM pg_roles WHERE rolname=current_user')->fetch(PDO::FETCH_ASSOC);
        self::assertSame([$database, $ownerUser, 1], [$identity['db'], $identity['role'], (int) $identity['safe']]);
        // Use unnamed parameterized statements; no session-level PREPARE/DEALLOCATE.
        $newPoolPdo = static function () use ($poolDsn, $appUser, $appPass, $options): PDO {
            $pdo = new PDO($poolDsn, $appUser, $appPass, $options);
            $pdo->setAttribute(Pgsql::ATTR_DISABLE_PREPARES, true);

            return $pdo;
        };
        $config = ['driver' => 'pgsql', 'rls_pooling' => 'transaction', 'rls_settings' => ['rls_test.tenant_id'], 'rls_search_path' => ['public']];
        $a = new GuardedPostgresConnection($newPoolPdo(), $database, '', $config);
        $b = new GuardedPostgresConnection($newPoolPdo(), $database, '', $config);
        $contextA = new RlsContext($a);
        $contextB = new RlsContext($b);
        $table = 'rls_pool_'.bin2hex(random_bytes(6));
        $owner->exec("CREATE TABLE $table (id integer PRIMARY KEY, tenant_id text NOT NULL)");
        try {
            $owner->exec("INSERT INTO $table VALUES (1,'a'),(2,'b')");
            $owner->exec("ALTER TABLE $table ENABLE ROW LEVEL SECURITY");
            $owner->exec("ALTER TABLE $table FORCE ROW LEVEL SECURITY");
            $owner->exec("CREATE POLICY tenant ON $table USING (tenant_id = nullif(pg_catalog.current_setting('rls_test.tenant_id', true), '')) WITH CHECK (tenant_id = nullif(pg_catalog.current_setting('rls_test.tenant_id', true), ''))");
            $owner->exec("GRANT SELECT, INSERT, UPDATE, DELETE ON $table TO \"$appUser\"");
            $run = static function (GuardedPostgresConnection $connection, RlsContext $context, string $tenant) use ($table, $database, $appUser): int {
                return $context->transaction(['rls_test.tenant_id' => $tenant], static function () use ($connection, $tenant, $table, $database, $appUser): int {
                    $identity = $connection->selectOne('SELECT pg_backend_pid() AS pid, current_database() AS db, current_user AS role, (NOT rolsuper AND NOT rolbypassrls)::int AS safe FROM pg_roles WHERE rolname=current_user');
                    self::assertSame([$database, $appUser, 1], [$identity->db, $identity->role, (int) $identity->safe]);
                    self::assertSame($tenant === '' ? [] : [$tenant], array_map(static fn ($row) => $row->tenant_id, $connection->select("SELECT tenant_id FROM $table ORDER BY id")));

                    return (int) $identity->pid;
                });
            };
            $pid = $run($a, $contextA, 'a');
            self::assertSame($pid, $run($b, $contextB, 'b'), 'Both clients must actually borrow the same backend.');
            self::assertSame($pid, $run($a, $contextA, ''), 'Missing authorized tenant must see no rows.');
            try {
                $contextA->transaction(['rls_test.tenant_id' => 'a'], static function () use ($a, $table): never {
                    $a->insert("INSERT INTO $table VALUES (?, ?)", [3, 'a']);
                    throw new RuntimeException('rollback sentinel');
                });
                self::fail('Expected rollback.');
            } catch (RuntimeException $error) {
                self::assertSame('rollback sentinel', $error->getMessage());
            }
            self::assertSame($pid, $run($a, $contextA, 'a'));
            self::assertSame($pid, $run($b, $contextB, 'b'));
            try {
                $a->selectOne("SELECT * FROM $table");
                self::fail('Query outside managed scope was accepted.');
            } catch (LogicException $error) {
                self::assertStringContainsString('explicit RLS transaction', $error->getMessage());
            }
            // Deliberately contaminate the disposable pool through an unmanaged client.
            // The application must reject the next scope instead of clearing a session GUC.
            $rogue = $newPoolPdo();
            $rogue->exec("SELECT set_config('rls_test.tenant_id', 'unexpected', false)");
            try {
                try {
                    $run($a, $contextA, 'a');
                    self::fail('Contaminated pool was accepted.');
                } catch (LogicException $error) {
                    self::assertStringContainsString('residual RLS settings', $error->getMessage());
                }
            } finally {
                // Test-only cleanup, never part of managed transaction pooling API.
                $rogue->exec("SELECT set_config('rls_test.tenant_id', '', false)");
            }

            // Transaction pooling does not reset arbitrary session SET state. The
            // next managed transaction must reject row_security=off instead of
            // executing tenant queries on a contaminated backend.
            $rogue->exec('SET row_security TO off');
            try {
                try {
                    $run($a, $contextA, 'a');
                    self::fail('Backend with row_security=off was accepted.');
                } catch (LogicException $error) {
                    self::assertStringContainsString('backend session state is not clean', $error->getMessage());
                }
            } finally {
                $rogue->exec('SET row_security TO on');
            }

            // PgBouncer 1.26 tracks search_path with PostgreSQL 18+, so a
            // different client may receive its own safe value on the same
            // backend. The contaminating client must still be rejected.
            $rogue->exec('SET search_path TO rls_missing_schema');
            try {
                $rogueConnection = new GuardedPostgresConnection($rogue, $database, '', $config);
                $rogueContext = new RlsContext($rogueConnection);
                try {
                    $run($rogueConnection, $rogueContext, 'a');
                    self::fail('Backend with an unexpected search_path was accepted.');
                } catch (LogicException $error) {
                    self::assertStringContainsString('including search_path', $error->getMessage());
                }

                // Both supported pool behaviours are safe: either the next
                // client gets its tracked path, or the guard rejects the leak.
                $rogue->exec('SET search_path TO rls_missing_schema');
                try {
                    self::assertSame($pid, $run($a, $contextA, 'a'));
                } catch (LogicException $error) {
                    self::assertStringContainsString('including search_path', $error->getMessage());
                }
            } finally {
                $rogue->exec('SET search_path TO public');
            }

            self::assertSame($pid, $run($b, $contextB, 'b'));
        } finally {
            $a->disconnect();
            $b->disconnect();
            $owner->exec("DROP TABLE $table");
        }
    }
}
