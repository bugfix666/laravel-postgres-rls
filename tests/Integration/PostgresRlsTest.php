<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Integration;

use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Context\Identity;
use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
use Bugfix666\LaravelPostgresRls\Context\IdentityResolverContract;
use Bugfix666\LaravelPostgresRls\Context\RlsContext;
use Bugfix666\LaravelPostgresRls\Context\RlsContextContract;
use Bugfix666\LaravelPostgresRls\Integration\LaravelContext;
use Bugfix666\LaravelPostgresRls\Integration\QueueMiddleware;
use Bugfix666\LaravelPostgresRls\Integration\RlsBlueprint;
use Bugfix666\LaravelPostgresRls\RlsSchema;
use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
use Bugfix666\LaravelPostgresRls\Security\PolicyBaseline;
use Bugfix666\LaravelPostgresRls\Security\RlsStatus;
use Illuminate\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Log\Context\Repository;
use LogicException;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use stdClass;

final class PostgresRlsTest extends TestCase
{
    private const A = '00000000-0000-4000-8000-000000000001';

    private const B = '00000000-0000-4000-8000-000000000002';

    private const SETTING = 'rls_test.tenant_id';

    public function test_real_non_owner_crud_and_session_cleanup(): void
    {
        $dsn = getenv('RLS_TEST_DSN');
        $database = getenv('RLS_TEST_DATABASE');
        if (! is_string($dsn) || ! str_starts_with($dsn, 'pgsql:') || ! is_string($database) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $database)) {
            self::markTestSkipped('Provide an explicitly disposable rls_test_* PostgreSQL database.');
        }
        $owner = $this->connection($dsn, 'RLS_TEST_OWNER_USER', 'RLS_TEST_OWNER_PASSWORD');
        $app = $this->connection($dsn, 'RLS_TEST_APP_USER', 'RLS_TEST_APP_PASSWORD');
        foreach ([$owner, $app] as $connection) {
            $identity = $connection->selectOne('SELECT current_database() AS database, current_user AS role, rolsuper::int AS super, rolbypassrls::int AS bypass FROM pg_roles WHERE rolname = current_user');
            self::assertSame($database, $identity->database);
            self::assertSame(0, (int) $identity->super);
            self::assertSame(0, (int) $identity->bypass);
        }
        self::assertNotSame($owner->selectOne('SELECT current_user AS role')->role, $app->selectOne('SELECT current_user AS role')->role);
        $role = (string) $app->selectOne('SELECT current_user AS role')->role;
        self::assertMatchesRegularExpression('/\Arls_test_[a-z0-9_]+\z/', $role);
        $table = 'rls_records_'.bin2hex(random_bytes(6));
        $owner->statement('CREATE TABLE '.$table.' (id integer PRIMARY KEY, tenant_id uuid NOT NULL)');
        try {
            $schema = new RlsSchema($owner);
            $owner->statement('CREATE POLICY tenant_policy ON '.$table.' USING (true)');
            try {
                $schema->protectTenantTable($table, 'tenant_policy', 'tenant_id', self::SETTING);
                self::fail('Duplicate policy was accepted.');
            } catch (PDOException $error) {
                self::assertSame('42710', (string) $error->getCode());
            }
            $flags = $owner->selectOne('SELECT relrowsecurity::int AS enabled, relforcerowsecurity::int AS forced FROM pg_catalog.pg_class WHERE oid = CAST(? AS regclass)', [$table]);
            self::assertSame([0, 0], [(int) $flags->enabled, (int) $flags->forced], 'Failed policy creation must roll back ENABLE and FORCE.');
            $schema->dropPolicy($table, 'tenant_policy');
            $schema->protectTenantTable($table, 'tenant_policy', 'tenant_id', self::SETTING);
            $owner->statement('GRANT SELECT, INSERT, UPDATE, DELETE ON '.$table.' TO "'.$role.'"');
            $context = new RlsContext($app);
            $audit = new RlsStatus($app);
            $report = $audit->inspect('public', [$table => ['tenant_policy']]);
            self::assertNotContains(false, array_column($report['checks'], 'passed'));

            // Column-level REFERENCES is not reported by has_table_privilege();
            // the audit must also inspect has_any_column_privilege().
            $owner->statement('GRANT REFERENCES (tenant_id) ON '.$table.' TO "'.$role.'"');
            try {
                $report = $audit->inspect('public', [$table => ['tenant_policy']]);
                self::assertFalse(array_column($report['checks'], 'passed', 'check')['public.'.$table.' no reachable TRUNCATE/REFERENCES/TRIGGER/MAINTAIN grant']);
            } finally {
                $owner->statement('REVOKE REFERENCES (tenant_id) ON '.$table.' FROM "'.$role.'"');
            }

            // PUBLIC grants are not members of pg_roles; effective privilege checks
            // for current_user must nevertheless detect them.
            $owner->statement('GRANT CREATE ON SCHEMA public TO PUBLIC');
            try {
                $report = $audit->inspect('public', [$table => ['tenant_policy']]);
                self::assertFalse(array_column($report['checks'], 'passed', 'check')['No dangerous role attributes, memberships or effective database/schema grants']);
            } finally {
                $owner->statement('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
            }

            // A runtime role must not have CREATE in any user schema, even when
            // that schema is not currently in search_path or is not the audited schema.
            $writableSchema = 'rls_writable_'.bin2hex(random_bytes(4));
            $owner->statement('CREATE SCHEMA "'.$writableSchema.'"');
            try {
                $owner->statement('GRANT CREATE ON SCHEMA "'.$writableSchema.'" TO "'.$role.'"');
                $app->statement('SET search_path TO pg_catalog');
                $report = $audit->inspect('public', [$table => ['tenant_policy']]);
                self::assertFalse(array_column($report['checks'], 'passed', 'check')['No dangerous role attributes, memberships or effective database/schema grants']);
            } finally {
                $app->statement('SET search_path TO public');
                $owner->statement('REVOKE CREATE ON SCHEMA "'.$writableSchema.'" FROM "'.$role.'"');
                $owner->statement('DROP SCHEMA "'.$writableSchema.'"');
            }

            $owner->statement('GRANT TEMPORARY ON DATABASE "'.$database.'" TO PUBLIC');
            try {
                $report = $audit->inspect('public', [$table => ['tenant_policy']]);
                self::assertFalse(array_column($report['checks'], 'passed', 'check')['Runtime has no TEMPORARY database privilege']);
            } finally {
                $owner->statement('REVOKE TEMPORARY ON DATABASE "'.$database.'" FROM PUBLIC');
            }

            $ownerReport = (new RlsStatus($owner))->inspect('public', [$table => ['tenant_policy']]);
            self::assertContains(false, array_column($ownerReport['checks'], 'passed'));
            $owner->statement('CREATE POLICY unexpected_policy ON '.$table.' AS RESTRICTIVE USING (true) WITH CHECK (true)');
            try {
                $report = $audit->inspect('public', [$table => ['tenant_policy']]);
                self::assertFalse(array_column($report['checks'], 'passed', 'check')['public.'.$table.' exact policy-name inventory']);
            } finally {
                (new RlsSchema($owner))->dropPolicy($table, 'unexpected_policy');
            }
            // Independent, known literal definition; do not generate expectations from the audited catalog.
            $schema->createPolicy($table, 'audit_probe', 'true', 'true', roles: [$role]);
            $expectedProbe = ['command' => 'ALL', 'mode' => 'PERMISSIVE', 'roles' => [$role], 'using' => 'true', 'check' => 'true'];
            // tenant_policy's canonical expression is collected from a separate owner query before drift.
            // The probe itself uses hard-coded literal expectations.
            $tenant = $owner->selectOne("SELECT qual, with_check FROM pg_catalog.pg_policies WHERE schemaname = 'public' AND tablename = ? AND policyname = 'tenant_policy'", [$table]);
            $definitions = [$table => [
                'tenant_policy' => ['command' => 'ALL', 'mode' => 'PERMISSIVE', 'roles' => ['PUBLIC'], 'using' => $tenant->qual, 'check' => $tenant->with_check],
                'audit_probe' => $expectedProbe,
            ]];
            $inventory = [$table => ['tenant_policy', 'audit_probe']];
            $candidate = PolicyBaseline::decode(json_encode($definitions, JSON_THROW_ON_ERROR), $inventory, false);
            $definitions = PolicyBaseline::decode(PolicyBaseline::encode($candidate), $inventory);
            $inspect = fn () => array_column($audit->inspect('public', $inventory, $definitions, true)['checks'], 'passed', 'check');
            try {
                self::assertNotContains(false, $inspect());
                $schema->alterPolicy($table, 'audit_probe', using: 'false');
                self::assertFalse($inspect()['public.'.$table.'.audit_probe exact using']);
                $schema->alterPolicy($table, 'audit_probe', using: 'true', check: 'false');
                self::assertFalse($inspect()['public.'.$table.'.audit_probe exact check']);
                $schema->alterPolicy($table, 'audit_probe', check: 'true', roles: []);
                self::assertFalse($inspect()['public.'.$table.'.audit_probe exact roles']);
                $schema->dropPolicy($table, 'audit_probe');
                $schema->createPolicy($table, 'audit_probe', 'true', 'true', command: PolicyCommand::Update, roles: [$role], mode: PolicyMode::Restrictive);
                $drift = $inspect();
                self::assertFalse($drift['public.'.$table.'.audit_probe exact command']);
                self::assertFalse($drift['public.'.$table.'.audit_probe exact mode']);
                self::assertFalse(array_column($audit->inspect('public', [$table => ['tenant_policy', 'audit_probe']], strictPolicies: true)['checks'], 'passed', 'check')['public.'.$table.' full policy definitions configured']);
            } finally {
                $schema->dropPolicy($table, 'audit_probe');
            }
            // Resolve afresh, never retain a previous identity in a long-lived worker.
            foreach ([self::A, self::B] as $identity) {
                self::assertSame($identity, $context->transactionFor(new IdentityResolver(fn (string $reference) => new Identity([self::SETTING => $reference])), $identity, fn () => $app->selectOne('SELECT current_setting(?, true) AS value', [self::SETTING])->value));
                self::assertNull($app->selectOne("SELECT NULLIF(current_setting(?, true), '') AS value", [self::SETTING])->value);
            }
            $otherSetting = 'rls_test.actor_id';
            $context->transaction([self::SETTING => self::A, $otherSetting => 'actor'], function () use ($app, $context, $otherSetting): void {
                self::assertSame('actor', $app->selectOne('SELECT current_setting(?, true) AS value', [$otherSetting])->value);
                try {
                    $context->setLocal('rls_test.undeclared', 'unsafe');
                    self::fail('Undeclared setting was accepted.');
                } catch (LogicException $error) {
                    self::assertStringContainsString('not declared', $error->getMessage());
                }
            });
            self::assertNull($app->selectOne("SELECT NULLIF(current_setting(?, true), '') AS value", [$otherSetting])->value);
            try {
                $context->transaction([self::SETTING => self::A], function () use ($app, $table): void {
                    $app->beginTransaction();
                    $app->table($table)->insert(['id' => 99, 'tenant_id' => self::A]);
                });
                self::fail('Leaked savepoint was accepted.');
            } catch (LogicException $error) {
                self::assertStringContainsString('owned transaction depth', $error->getMessage());
            }
            self::assertSame(0, $app->transactionLevel());
            self::assertSame(0, $context->transaction([self::SETTING => self::A], fn () => $app->table($table)->where('id', 99)->count()));
            foreach ([self::A, self::B] as $i => $tenant) {
                $context->transaction([self::SETTING => $tenant], fn () => $app->table($table)->insert(['id' => $i + 1, 'tenant_id' => $tenant]));
            }
            self::assertSame(0, $app->table($table)->count());
            self::assertSame(0, $owner->table($table)->count(), 'FORCE RLS also constrains the owner.');
            $context->transaction([self::SETTING => self::A], function () use ($app, $table): void {
                self::assertSame(1, $app->table($table)->count());
                self::assertSame(0, $app->table($table)->where('id', 2)->update(['tenant_id' => self::A]));
                self::assertSame(0, $app->table($table)->where('id', 2)->delete());
            });
            foreach ([
                fn () => $app->table($table)->insert(['id' => 3, 'tenant_id' => self::B]),
                fn () => $app->table($table)->where('id', 1)->update(['tenant_id' => self::B]),
            ] as $forbidden) {
                try {
                    $context->transaction([self::SETTING => self::A], $forbidden);
                    self::fail('Cross-tenant write was allowed.');
                } catch (PDOException $error) {
                    self::assertSame('42501', (string) $error->getCode());
                }
                self::assertSame(0, $app->transactionLevel());
                self::assertSame(0, $app->table($table)->count());
            }
            try {
                $context->runIsolatedSession([self::SETTING], function () use ($context, $app, $table): never {
                    $context->setSession(self::SETTING, self::A);
                    self::assertSame(1, $app->table($table)->count());
                    $app->beginTransaction();
                    throw new RuntimeException('abort scope');
                });
                self::fail('Expected abort.');
            } catch (RuntimeException $error) {
                self::assertSame('abort scope', $error->getMessage());
            }
            self::assertSame(0, $app->transactionLevel());
            self::assertSame(0, $app->table($table)->count());
            $context->transaction([self::SETTING => self::B], fn () => self::assertSame(1, $app->table($table)->where('id', 2)->count()));
        } finally {
            $app->disconnect();
            try {
                $owner->statement('DROP TABLE '.$table);
            } finally {
                $owner->disconnect();
            }
        }
    }

    public function test_real_transaction_guards_and_reconnect_block(): void
    {
        $dsn = getenv('RLS_TEST_DSN');
        $database = getenv('RLS_TEST_DATABASE');
        if (! is_string($dsn) || ! str_starts_with($dsn, 'pgsql:') || ! is_string($database) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $database)) {
            self::markTestSkipped('Provide an explicitly disposable rls_test_* PostgreSQL database.');
        }
        $app = $this->connection($dsn, 'RLS_TEST_APP_USER', 'RLS_TEST_APP_PASSWORD');
        $identity = $app->selectOne('SELECT current_database() AS database, current_user AS role, rolsuper::int AS super, rolbypassrls::int AS bypass FROM pg_roles WHERE rolname = current_user');
        self::assertSame($database, $identity->database);
        self::assertSame([0, 0], [(int) $identity->super, (int) $identity->bypass]);
        $context = new RlsContext($app);
        $settings = [self::SETTING => self::A];
        $expect = static function (\Closure $operation, string $message): void {
            try {
                $operation();
                self::fail('Expected guard failure: '.$message);
            } catch (LogicException $error) {
                self::assertStringContainsString($message, $error->getMessage());
            }
        };
        try {
            $expect(fn () => $context->setSession(self::SETTING, self::A), 'active isolated');
            $context->transaction($settings, function () use ($app, $context, $expect): void {
                $expect(fn () => $app->commit(), 'Only the RLS scope');
                $expect(fn () => $app->rollBack(), 'Only the RLS scope');
                $expect(fn () => $context->clear([self::SETTING]), 'Session cleanup');
                self::assertSame(self::A, $app->transaction(fn () => $app->selectOne('SELECT current_setting(?, true) AS value', [self::SETTING])->value));
            });
            foreach ([fn (\Closure $callback) => $context->transaction($settings, $callback), fn (\Closure $callback) => $app->transaction($callback)] as $transaction) {
                foreach (['rollBack', 'commit'] as $completion) {
                    $expect(fn () => $transaction(function () use ($app, $expect, $completion): void {
                        // Read-only probe: no committed business writes in this deliberate misuse.
                        $pdo = $app->getPdo();
                        $pdo->{$completion}();
                        $pdo->beginTransaction();
                        $expect(fn () => $app->selectOne('SELECT 1'), 'marker changed');
                    }), 'marker changed');
                    self::assertSame(0, $app->transactionLevel());
                    self::assertNull($app->selectOne("SELECT NULLIF(current_setting(?, true), '') AS value", [self::SETTING])->value);
                }
            }
            $reconnects = 0;
            $app->setReconnector(static function () use (&$reconnects): void {
                $reconnects++;
            });
            $expect(fn () => $context->runIsolatedSession([self::SETTING], function () use ($app, $context, $expect): void {
                $context->setSession(self::SETTING, self::A);
                $expect(fn () => $app->reconnect(), 'Reconnect');
                $expect(fn () => $app->selectOne('SELECT 1'), 'Reconnect');
            }), 'Reconnect');
            self::assertSame(0, $reconnects);
            self::assertSame(0, $app->transactionLevel());
            self::assertNull($app->selectOne("SELECT NULLIF(current_setting(?, true), '') AS value", [self::SETTING])->value);
        } finally {
            $app->disconnect();
        }
    }

    public function test_lost_session_connection_is_not_replayed_on_another_backend(): void
    {
        $dsn = getenv('RLS_TEST_DSN');
        $database = getenv('RLS_TEST_DATABASE');
        if (! is_string($dsn) || ! str_starts_with($dsn, 'pgsql:') || ! is_string($database) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $database)) {
            self::markTestSkipped('Provide an explicitly disposable rls_test_* PostgreSQL database.');
        }
        $app = $this->connection($dsn, 'RLS_TEST_APP_USER', 'RLS_TEST_APP_PASSWORD');
        $other = $this->connection($dsn, 'RLS_TEST_APP_USER', 'RLS_TEST_APP_PASSWORD');
        try {
            foreach ([$app, $other] as $connection) {
                $identity = $connection->selectOne('SELECT current_database() AS database, rolsuper::int AS super, rolbypassrls::int AS bypass FROM pg_roles WHERE rolname = current_user');
                self::assertSame($database, $identity->database);
                self::assertSame([0, 0], [(int) $identity->super, (int) $identity->bypass]);
            }
            $reconnects = 0;
            $app->setReconnector(function () use (&$reconnects, $app, $other): void {
                $reconnects++;
                $app->setPdo($other->getPdo());
            });
            $context = new RlsContext($app);
            $returned = false;
            try {
                $context->runIsolatedSession([self::SETTING], function () use ($context, $app, $other, &$returned): void {
                    $context->setSession(self::SETTING, self::A);
                    $pid = (int) $app->selectOne('SELECT pg_backend_pid() AS pid')->pid;
                    self::assertNotSame($pid, (int) $other->selectOne('SELECT pg_backend_pid() AS pid')->pid);
                    self::assertSame(1, (int) $other->selectOne('SELECT pg_terminate_backend(?)::int AS stopped', [$pid])->stopped);
                    $app->selectOne('SELECT 1');
                    $returned = true;
                });
                self::fail('Lost scoped connection reported success.');
            } catch (LogicException|PDOException $error) {
                self::assertFalse($returned);
            }
            self::assertSame(0, $reconnects);
            self::assertNull($other->selectOne("SELECT NULLIF(current_setting(?, true), '') AS value", [self::SETTING])->value);
        } finally {
            $app->disconnect();
            $other->disconnect();
        }
    }

    public function test_native_blueprint_and_queue_reauthorization_on_non_owner_connection(): void
    {
        $dsn = getenv('RLS_TEST_DSN');
        $database = getenv('RLS_TEST_DATABASE');
        if (! is_string($dsn) || ! str_starts_with($dsn, 'pgsql:') || ! is_string($database) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $database)) {
            self::markTestSkipped('Provide an explicitly disposable rls_test_* PostgreSQL database.');
        }
        $owner = $this->connection($dsn, 'RLS_TEST_OWNER_USER', 'RLS_TEST_OWNER_PASSWORD');
        $app = $this->connection($dsn, 'RLS_TEST_APP_USER', 'RLS_TEST_APP_PASSWORD');
        foreach ([$owner, $app] as $connection) {
            $identity = $connection->selectOne('SELECT current_database() AS database, current_user AS role, rolsuper::int AS super, rolbypassrls::int AS bypass FROM pg_roles WHERE rolname = current_user');
            self::assertSame($database, $identity->database);
            self::assertSame([0, 0], [(int) $identity->super, (int) $identity->bypass]);
        }
        $role = (string) $app->selectOne('SELECT current_user AS role')->role;
        self::assertMatchesRegularExpression('/\Arls_test_[a-z0-9_]+\z/', $role);
        self::assertNotSame($role, $owner->selectOne('SELECT current_user AS role')->role);
        $table = 'rls_blueprint_'.bin2hex(random_bytes(6));
        $failed = $table.'_failed';
        $previous = Container::getInstance();
        try {
            // A real invalid policy must roll back even CREATE TABLE, not merely its policy.
            try {
                $owner->getSchemaBuilder()->create($failed, function (RlsBlueprint $blueprint): void {
                    $blueprint->uuid('tenant_id');
                    $blueprint->protectTenant('tenant', 'missing_column', self::SETTING);
                });
                self::fail('Invalid policy accepted');
            } catch (PDOException $error) {
                self::assertSame('42703', (string) $error->getCode());
            }
            self::assertNull($owner->selectOne('SELECT to_regclass(?)::text AS name', [$failed])->name);
            $owner->getSchemaBuilder()->create($table, function (RlsBlueprint $blueprint): void {
                $blueprint->integer('id')->primary();
                $blueprint->uuid('tenant_id');
                $blueprint->protectTenant('tenant', 'tenant_id', self::SETTING);
            });
            $owner->statement('GRANT SELECT, INSERT ON '.$table.' TO "'.$role.'"');
            $rls = new RlsContext($app);
            $active = true;
            $calls = 0;
            $resolver = new IdentityResolver(static function (string $reference) use (&$active, &$calls): Identity {
                $calls++;
                if (! $active || ! in_array($reference, [self::A, self::B], true)) {
                    throw new LogicException('Access denied');
                }

                return new Identity([self::SETTING => $reference]);
            });
            $container = new Container;
            Container::setInstance($container);
            // Event dispatching is incidental here; this test verifies context cleanup and queue reauthorization.
            $dispatcher = $this->createStub(Dispatcher::class);
            $context = new LaravelContext(new Repository($dispatcher));
            $container->instance(LaravelContext::class, $context);
            $container->instance(IdentityResolverContract::class, $resolver);
            $container->instance(RlsContextContract::class, $rls);
            $job = new stdClass;
            foreach ([self::A, self::B] as $id => $reference) {
                $context->withReference('stale-reference', function () use ($reference, $job, $id, $app, $table): void {
                    (new QueueMiddleware($reference))->handle($job, function () use ($reference, $id, $app, $table): void {
                        $app->table($table)->insert(['id' => $id + 1, 'tenant_id' => $reference]);
                        self::assertSame([$reference], $app->table($table)->pluck('tenant_id')->all());
                    });
                });
                self::assertNull($context->reference());
                self::assertSame(0, $app->table($table)->count());
            }
            $active = false;
            try {
                (new QueueMiddleware(self::A))->handle($job, static fn () => self::fail('Revoked job executed'));
                self::fail('Revoked job accepted');
            } catch (LogicException $error) {
                self::assertSame('Access denied', $error->getMessage());
            }
            self::assertSame(3, $calls);
            self::assertNull($context->reference());
            self::assertSame(0, $app->transactionLevel());
        } finally {
            Container::setInstance($previous);
            $owner->statement('DROP TABLE IF EXISTS '.$table);
            $owner->statement('DROP TABLE IF EXISTS '.$failed);
            $owner->disconnect();
            $app->disconnect();
        }
    }

    private function connection(string $dsn, string $userKey, string $passwordKey): GuardedPostgresConnection
    {
        $user = getenv($userKey);
        $password = getenv($passwordKey);
        if (! is_string($user) || ! is_string($password) || ! preg_match('/\Arls_test_[a-z0-9_]+\z/', $user)) {
            throw new RuntimeException('Disposable test roles and credentials are required.');
        }

        return new GuardedPostgresConnection(new PDO($dsn, $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]), '', '', ['driver' => 'pgsql']);
    }
}
