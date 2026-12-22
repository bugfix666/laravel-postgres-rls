<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Integration;

use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Context\RlsContext;
use LogicException;
use PDO;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class MigrationRolesTest extends TestCase
{
    public function test_narrow_migration_role_policy_preserves_transaction_and_rls_boundaries(): void
    {
        $dsn = getenv('RLS_TEST_DSN');
        $database = getenv('RLS_TEST_DATABASE');
        $owner = getenv('RLS_TEST_OWNER_USER');
        $password = getenv('RLS_TEST_OWNER_PASSWORD');
        $role = getenv('RLS_TEST_MIGRATION_ROLE');
        $unsafe = getenv('RLS_TEST_UNSAFE_MIGRATION_ROLE');
        if (! is_string($dsn) || ! str_starts_with($dsn, 'pgsql:')
            || ! is_string($database) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $database)
            || ! is_string($owner) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $owner)
            || ! is_string($password) || ! is_string($role) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $role)
            || ! is_string($unsafe) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $unsafe) || $unsafe === $role) {
            throw new RuntimeException('Disposable test database, owner and migration role are required.');
        }
        $pdo = new PDO($dsn, $owner, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $connection = new GuardedPostgresConnection($pdo, '', '', ['driver' => 'pgsql',
            'rls_migration_login' => $owner, 'rls_migration_roles' => [$role]]);
        $identity = $connection->selectOne('SELECT current_database() AS database, current_user AS login');
        self::assertSame($database, $identity->database);
        self::assertSame($owner, $identity->login);
        $properties = $connection->selectOne('SELECT rolcanlogin::int AS login, rolsuper::int AS super, rolbypassrls::int AS bypass FROM pg_catalog.pg_roles WHERE rolname = ?', [$role]);
        self::assertNotNull($properties);
        self::assertSame([0, 0, 0], [(int) $properties->login, (int) $properties->super, (int) $properties->bypass]);

        $quoted = '"'.$role.'"';
        $connection->transaction(function () use ($connection, $quoted, $role): void {
            $connection->statement('SET LOCAL ROLE '.$quoted);
            self::assertSame($role, $connection->selectOne('SELECT current_user AS role')->role);
            $connection->statement('RESET ROLE');
        });
        self::assertSame($owner, $connection->selectOne('SELECT current_user AS role')->role);

        foreach (['unreset', 'unreset_session', 'rls_context'] as $case) {
            try {
                $connection->transaction(function () use ($connection, $quoted, $case): void {
                    $connection->statement(($case === 'unreset_session' ? 'SET ROLE ' : 'SET LOCAL ROLE ').$quoted);
                    if ($case === 'rls_context') {
                        (new RlsContext($connection))->setLocal('rls_test.tenant_id', '00000000-0000-4000-8000-000000000001');
                    }
                });
                self::fail('Unsafe delegated transaction was accepted.');
            } catch (LogicException) {
                self::assertSame(0, $connection->transactionLevel());
                self::assertSame($owner, $connection->selectOne('SELECT current_user AS role')->role);
            }
        }
        $unsafeRole = $connection->selectOne('SELECT rolcanlogin::int AS login, rolcreatedb::int AS createdb FROM pg_catalog.pg_roles WHERE rolname = ?', [$unsafe]);
        self::assertNotNull($unsafeRole);
        self::assertSame([0, 1], [(int) $unsafeRole->login, (int) $unsafeRole->createdb]);
        foreach ([
            [['driver' => 'pgsql'], $role],
            [['driver' => 'pgsql', 'rls_migration_login' => 'rls_test_wrong_login', 'rls_migration_roles' => [$role]], $role],
            [['driver' => 'pgsql', 'rls_migration_login' => $owner, 'rls_migration_roles' => ['rls_test_other_role']], $role],
            [['driver' => 'pgsql', 'rls_migration_login' => $owner, 'rls_migration_roles' => [$unsafe]], $unsafe],
        ] as [$config, $target]) {
            $strict = new GuardedPostgresConnection($pdo, '', '', $config);
            try {
                $strict->transaction(function () use ($strict, $target): void {
                    $strict->statement('SET LOCAL ROLE "'.$target.'"');
                    $strict->selectOne('SELECT 1');
                });
                self::fail('Unsafe delegated role was accepted.');
            } catch (LogicException) {
                self::assertSame(0, $strict->transactionLevel());
                self::assertSame($owner, $strict->selectOne('SELECT current_user AS role')->role);
            }
        }
        foreach ([
            ['driver' => 'pgsql', 'rls_migration_login' => $owner],
            ['driver' => 'pgsql', 'rls_migration_roles' => [$role]],
            ['driver' => 'pgsql', 'rls_migration_login' => $owner, 'rls_migration_roles' => []],
            ['driver' => 'pgsql', 'rls_migration_login' => $owner, 'rls_migration_roles' => [$role, $role]],
            ['driver' => 'pgsql', 'rls_migration_login' => $owner, 'rls_migration_roles' => ['bad;role']],
            ['driver' => 'pgsql', 'rls_migration_login' => $owner, 'rls_migration_roles' => [$role], 'rls_pooling' => 'transaction'],
        ] as $config) {
            $invalid = new GuardedPostgresConnection($pdo, '', '', $config);
            try {
                $invalid->transaction(fn () => $invalid->selectOne('SELECT 1'));
                self::fail('Invalid migration role policy was accepted.');
            } catch (LogicException) {
                self::assertSame(0, $invalid->transactionLevel());
                self::assertSame($owner, $connection->selectOne('SELECT current_user AS role')->role);
            }
        }
        $connection->disconnect();
    }
}
