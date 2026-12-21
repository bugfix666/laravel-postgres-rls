<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Unit;

use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
use Bugfix666\LaravelPostgresRls\Context\RlsContext;
use Illuminate\Database\Connection;
use InvalidArgumentException;
use LogicException;
use PDO;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class RlsContextTest extends TestCase
{
    public function test_local_context_requires_a_transaction_and_uses_the_writer(): void
    {
        $connection = $this->createStub(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $statement = $this->mockScopePdo($connection);
        $statement->expects(self::once())->method('execute')
            ->with(['example.tenant_id', 'tenant'])->willReturn(true);
        (new RlsContext($connection))->setLocal('example.tenant_id', 'tenant');
    }

    public function test_local_context_outside_transaction_fails_without_sql(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(LogicException::class);
        (new RlsContext($connection))->setLocal('example.tenant_id', 'tenant');
    }

    public function test_local_context_rejects_missing_writer_before_sql_or_reconnect(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $connection->method('getRawPdo')->willReturn(null);
        $connection->expects(self::never())->method('getPdo');
        $connection->expects(self::never())->method('selectOne');
        $connection->expects(self::never())->method('reconnect');
        $this->expectExceptionMessage('live writer PDO');
        (new RlsContext($connection))->setLocal('example.tenant_id', 'tenant');
    }

    public function test_local_context_rejects_writer_without_physical_transaction(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $pdo = $this->createStub(PDO::class);
        $pdo->method('inTransaction')->willReturn(false);
        $connection->method('getRawPdo')->willReturn($pdo);
        $connection->expects(self::never())->method('selectOne');
        $this->expectExceptionMessage('transaction states disagree');
        (new RlsContext($connection))->setLocal('example.tenant_id', 'tenant');
    }

    public function test_unsupported_driver_is_not_a_silent_no_op(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('sqlite');
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(LogicException::class);
        (new RlsContext($connection))->setSession('example.tenant_id', 'tenant');
    }

    public function test_clear_validates_every_name_before_setting_any_value(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(InvalidArgumentException::class);
        (new RlsContext($connection))->clear(['example.tenant_id', 'role']);
    }

    public function test_scope_rolls_back_leaked_transaction_and_clears_on_exception(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $level = 0;
        $connection->method('transactionLevel')->willReturnCallback(static function () use (&$level): int {
            return $level;
        });
        $connection->expects(self::once())->method('rollBack')->willReturnCallback(static function () use (&$level): void {
            $level--;
        });
        $calls = [];
        $statement->expects(self::exactly(3))->method('execute')->willReturnCallback(static function (array $bindings) use (&$calls): bool {
            $calls[] = $bindings;

            return true;
        });
        $context = new RlsContext($connection);
        try {
            $context->runIsolatedSession(['example.tenant_id'], function () use ($context, &$level): never {
                $context->setSession('example.tenant_id', 'tenant-a');
                $level++;
                throw new RuntimeException('operation failed');
            });
            self::fail('Expected operation failure.');
        } catch (RuntimeException $error) {
            self::assertSame('operation failed', $error->getMessage());
        }
        self::assertSame(0, $level);
        self::assertSame([
            ['example.tenant_id', ''],
            ['example.tenant_id', 'tenant-a'],
            ['example.tenant_id', ''],
        ], $calls);
    }

    public function test_cleanup_failure_disconnects_and_does_not_run_callback(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $statement->expects(self::once())->method('execute')->willThrowException(new RuntimeException('connection failed'));
        $connection->expects(self::once())->method('disconnect');
        $context = new RlsContext($connection);
        $this->expectExceptionMessage('connection failed');
        $context->runIsolatedSession(['example.tenant_id'], static fn () => self::fail('Unsafe scope executed.'));
    }

    public function test_clear_rejects_missing_writer_before_either_setting_is_changed(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $connection->method('getRawPdo')->willReturn(null);
        $connection->expects(self::never())->method('selectOne');
        $connection->expects(self::never())->method('getPdo');
        $this->expectExceptionMessage('live writer PDO');
        (new RlsContext($connection))->clear(['example.tenant_id']);
    }

    public function test_clear_removes_session_and_local_values_in_caller_transaction(): void
    {
        $connection = $this->createStub(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $statement = $this->mockScopePdo($connection);
        $calls = [];
        $statement->expects(self::exactly(2))->method('execute')->willReturnCallback(static function (array $bindings) use (&$calls): bool {
            $calls[] = $bindings;

            return true;
        });
        (new RlsContext($connection))->clear(['example.tenant_id']);
        self::assertSame([
            ['example.tenant_id', ''],
            ['example.tenant_id', ''],
        ], $calls);
    }

    public function test_transaction_helper_rejects_nested_transaction(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(LogicException::class);
        (new RlsContext($connection))->transaction(['example.tenant_id' => 'tenant-a'], static fn () => null);
    }

    public function test_overlapping_scopes_on_same_connection_are_rejected_across_instances(): void
    {
        $connection = $this->createStub(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $statement->expects(self::exactly(2))->method('execute')->willReturn(true);
        $first = new RlsContext($connection);
        $second = new RlsContext($connection);
        $this->expectExceptionMessage('Overlapping RLS session scopes');
        $first->runIsolatedSession(['example.tenant_id'], static fn () => $second->runIsolatedSession(['example.tenant_id'], static fn () => self::fail('Nested scope executed.')));
    }

    public function test_exit_cleanup_failure_disconnects_and_releases_scope_guard(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $fail = false;
        $statement->expects(self::exactly(4))->method('execute')->willReturnCallback(static function () use (&$fail): bool {
            if ($fail) {
                throw new RuntimeException('exit cleanup failed');
            }

            return true;
        });
        $connection->expects(self::once())->method('disconnect');
        $context = new RlsContext($connection);
        try {
            $context->runIsolatedSession(['example.tenant_id'], static function () use (&$fail): void {
                $fail = true;
            });
            self::fail('Expected cleanup failure.');
        } catch (RuntimeException $error) {
            self::assertSame('exit cleanup failed', $error->getMessage());
        }
        $fail = false;
        self::assertSame(42, $context->runIsolatedSession(['example.tenant_id'], static fn () => 42));
    }

    public function test_batch_is_one_parameterized_statement_and_validates_every_value_before_sql(): void
    {
        $connection = $this->createStub(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $statement = $this->mockScopePdo($connection);
        $statement->expects(self::once())->method('execute')
            ->with(['example.tenant_id', 'tenant', 'example.actor_id', 'actor'])->willReturn(true);
        $context = new RlsContext($connection);
        $context->setManyLocal(['example.tenant_id' => 'tenant', 'example.actor_id' => 'actor']);
        $this->expectException(InvalidArgumentException::class);
        $context->setManyLocal(['example.tenant_id' => 'tenant', 'example.actor_id' => 42]);
    }

    public function test_scope_disallows_undeclared_settings_across_context_instances(): void
    {
        $connection = $this->createStub(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $statement->expects(self::exactly(2))->method('execute')->with(['example.tenant_id', ''])->willReturn(true);
        $context = new RlsContext($connection);
        $this->expectExceptionMessage('not declared');
        $context->runIsolatedSession(['example.tenant_id'], static function () use ($connection): void {
            (new RlsContext($connection))->setManySession(['example.tenant_id' => 'a', 'example.actor_id' => 'b']);
        });
    }

    public function test_scope_validates_names_before_opening_connection(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->expects(self::never())->method('getPdo');
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(InvalidArgumentException::class);
        (new RlsContext($connection))->runIsolatedSession(['example.tenant_id', 'role'], static fn () => null);
    }

    public function test_read_write_split_is_rejected_before_sql(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getRawReadPdo')->willReturn(static fn () => null);
        $connection->expects(self::never())->method('selectOne');
        $this->expectExceptionMessage('read/write split');
        (new RlsContext($connection))->setSession('example.tenant_id', 'a');
    }

    public function test_changed_writer_is_disconnected_and_never_reported_as_success(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $original = $this->createStub(PDO::class);
        $original->method('inTransaction')->willReturn(false);
        $original->method('getAttribute')->willReturn(false);
        // This scope starts on a clean session; the test changes only the writer afterward.
        $stateStatement = $this->createStub(\PDOStatement::class);
        $stateStatement->method('fetch')->willReturn([
            'same_role' => 1,
            'row_security_on' => 1,
            'no_temp_schema' => 1,
            'no_temp_privilege' => 1,
        ]);
        $original->method('query')->willReturn($stateStatement);
        $writeStatement = $this->createStub(\PDOStatement::class);
        $writeStatement->method('execute')->willReturn(true);
        $writeStatement->method('closeCursor')->willReturn(true);
        $original->method('prepare')->willReturn($writeStatement);
        $current = $original;
        $connection->method('getPdo')->willReturn($original);
        $connection->method('getRawPdo')->willReturnCallback(static function () use (&$current): PDO {
            return $current;
        });
        $connection->expects(self::once())->method('disconnect');
        $replacement = $this->createStub(PDO::class);
        $this->expectExceptionMessage('writer connection changed');
        (new RlsContext($connection))->runIsolatedSession(['example.tenant_id'], static function () use (&$current, $replacement): int {
            $current = $replacement;

            return 42;
        });
    }

    public function test_shared_writer_cannot_start_another_scope_through_a_second_wrapper(): void
    {
        $pdo = $this->createStub(PDO::class);
        $pdo->method('inTransaction')->willReturn(false);
        $pdo->method('getAttribute')->willReturn(false);
        // The first wrapper's session is clean; the second must fail on PDO ownership.
        $stateStatement = $this->createStub(\PDOStatement::class);
        $stateStatement->method('fetch')->willReturn([
            'same_role' => 1,
            'row_security_on' => 1,
            'no_temp_schema' => 1,
            'no_temp_privilege' => 1,
        ]);
        $pdo->method('query')->willReturn($stateStatement);
        $first = $this->createStub(GuardedPostgresConnection::class);
        $second = $this->createStub(GuardedPostgresConnection::class);
        foreach ([$first, $second] as $connection) {
            $connection->method('getDriverName')->willReturn('pgsql');
            $connection->method('getPdo')->willReturn($pdo);
            $connection->method('getRawPdo')->willReturn($pdo);
            $connection->method('transactionLevel')->willReturn(0);
        }
        $firstPdoStatement = $this->createMock(\PDOStatement::class);
        $first->method('getRawPdo')->willReturn($pdo);
        $first->method('getPdo')->willReturn($pdo);
        $pdo->method('prepare')->willReturn($firstPdoStatement);
        $firstPdoStatement->expects(self::exactly(2))->method('execute')->willReturn(true);
        $firstPdoStatement->method('closeCursor')->willReturn(true);
        $this->expectExceptionMessage('same writer PDO');
        (new RlsContext($first))->runIsolatedSession(['example.tenant_id'], static fn () => (new RlsContext($second))->runIsolatedSession(['example.tenant_id'], static fn () => null));
    }

    public function test_persistent_writer_is_rejected_before_context_is_written(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $pdo = $this->createStub(PDO::class);
        $pdo->method('getAttribute')->willReturn(true);
        $connection->expects(self::once())->method('getPdo')->willReturn($pdo);
        $connection->expects(self::never())->method('selectOne');
        $this->expectExceptionMessage('non-persistent');
        (new RlsContext($connection))->runIsolatedSession(['example.tenant_id'], static fn () => self::fail('Unsafe scope executed.'));
    }

    public function test_transaction_helper_rolls_back_leaked_nested_transaction_instead_of_committing(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $statement->expects(self::exactly(3))->method('execute')->willReturn(true);
        $level = 0;
        $connection->method('transactionLevel')->willReturnCallback(static function () use (&$level): int {
            return $level;
        });
        $connection->expects(self::once())->method('beginTransaction')->willReturnCallback(static function () use (&$level): void {
            $level++;
        });
        $connection->expects(self::never())->method('commit');
        $connection->expects(self::exactly(2))->method('rollBack')->willReturnCallback(static function () use (&$level): void {
            $level--;
        });
        try {
            (new RlsContext($connection))->transaction(['example.tenant_id' => 'a'], static function () use (&$level): int {
                $level++;

                return 42;
            });
            self::fail('Leaked transaction was reported as success.');
        } catch (LogicException $error) {
            self::assertStringContainsString('owned transaction depth', $error->getMessage());
        }
        self::assertSame(0, $level);
    }

    public function test_successful_session_callback_with_leaked_transaction_is_not_success(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $statement->expects(self::exactly(2))->method('execute')->willReturn(true);
        $level = 0;
        $connection->method('transactionLevel')->willReturnCallback(static function () use (&$level): int {
            return $level;
        });
        $connection->expects(self::once())->method('rollBack')->willReturnCallback(static function () use (&$level): void {
            $level--;
        });
        try {
            (new RlsContext($connection))->runIsolatedSession(['example.tenant_id'], static function () use (&$level): int {
                $level++;

                return 42;
            });
            self::fail('Rolled-back operation was reported as success.');
        } catch (LogicException $error) {
            self::assertStringContainsString('rolled back', $error->getMessage());
        }
        self::assertSame(0, $level);
    }

    public function test_disconnected_scope_fails_before_sql(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $connection->expects(self::once())->method('getPdo')->willReturn(null);
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('live writer PDO');
        (new RlsContext($connection))->runIsolatedSession(['example.tenant_id'], static fn () => self::fail('Unsafe scope executed.'));
    }

    public function test_resolver_failure_does_not_open_scope_or_execute_callback(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $connection->expects(self::never())->method('getPdo');
        $connection->expects(self::never())->method('beginTransaction');
        $this->expectExceptionMessage('not authorized');
        (new RlsContext($connection))->transactionFor(new IdentityResolver(static fn () => throw new LogicException('not authorized')), 'reference', static fn () => self::fail('Callback ran'));
    }

    public function test_resolver_is_not_called_inside_existing_session_scope(): void
    {
        $connection = $this->createStub(GuardedPostgresConnection::class);
        $statement = $this->mockScopePdo($connection);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $statement->expects(self::exactly(2))->method('execute')->willReturn(true);
        $context = new RlsContext($connection);
        $this->expectExceptionMessage('Overlapping RLS session scopes');
        $context->runIsolatedSession(['example.tenant_id'], static fn () => $context->transactionFor(
            new IdentityResolver(static fn () => self::fail('Resolver ran inside existing scope')), 'reference', static fn () => self::fail('Callback ran'),
        ));
    }

    public function test_session_settings_require_a_managed_scope(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->expects(self::never())->method('selectOne');
        $this->expectExceptionMessage('active isolated session scope');
        (new RlsContext($connection))->setSession('example.tenant_id', 'tenant');
    }

    public function test_session_scope_cannot_run_inside_existing_transaction(): void
    {
        $connection = $this->createMock(GuardedPostgresConnection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(1);
        $connection->expects(self::never())->method('getPdo');
        $this->expectExceptionMessage('no existing transaction');
        (new RlsContext($connection))->runIsolatedSession(['example.tenant_id'], static fn () => self::fail('Unsafe scope executed.'));
    }

    public function test_plain_connection_cannot_silently_run_unguarded_rls(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->expects(self::never())->method('selectOne');
        $this->expectExceptionMessage('GuardedPostgresConnection');
        (new RlsContext($connection))->transaction(['example.tenant_id' => 'tenant'], static fn () => self::fail('Unsafe scope executed.'));
    }

    private function mockScopePdo(Connection&Stub $connection): MockObject
    {
        $pdo = $this->createStub(PDO::class);
        $statement = $this->createMock(\PDOStatement::class);
        $stateStatement = $this->createStub(\PDOStatement::class);
        $marker = null;
        $pdo->method('getAttribute')->willReturn(false);
        $pdo->method('exec')->willReturnCallback(static function (string $sql) use (&$marker): int {
            if (preg_match("/scope_token', '([a-f0-9]{64})', true/", $sql, $matches) === 1) {
                $marker = $matches[1];
            }

            return 0;
        });
        $pdo->method('inTransaction')->willReturnCallback(static fn (): bool => $connection->transactionLevel() > 0);
        $pdo->method('prepare')->willReturn($statement);
        $pdo->method('query')->willReturn($stateStatement);
        $stateStatement->method('fetch')->willReturnCallback(static fn (): array => [
            'marker' => $marker,
            'same_role' => 1,
            'row_security_on' => 1,
            'no_temp_schema' => 1,
            'no_temp_privilege' => 1,
        ]);
        $statement->method('execute')->willReturn(true);
        $statement->method('closeCursor')->willReturn(true);
        $stateStatement->method('closeCursor')->willReturn(true);
        $connection->method('getPdo')->willReturn($pdo);
        $connection->method('getRawPdo')->willReturn($pdo);

        return $statement;
    }
}
