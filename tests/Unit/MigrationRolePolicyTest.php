<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Unit;

use Bugfix666\LaravelPostgresRls\Transaction\TransactionMarker;
use LogicException;
use PDO;
use PDOStatement;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MigrationRolePolicyTest extends TestCase
{
    private function pdo(array $row): PDO
    {
        $statement = $this->createStub(PDOStatement::class);
        $statement->method('fetch')->willReturn($row);
        $pdo = $this->createStub(PDO::class);
        $pdo->method('inTransaction')->willReturn(true);
        $pdo->method('query')->willReturn($statement);

        return $pdo;
    }

    private static function row(): array
    {
        return ['marker' => 'test-marker', 'same_role' => 0, 'active_role' => 'test_coordinator',
            'login_role' => 'test_migrator', 'safe_delegated_role' => 1, 'safe_migration_login' => 1, 'row_security_on' => 1,
            'no_temp_schema' => 1, 'no_temp_privilege' => 1, 'search_path' => '["public"]'];
    }

    public function test_only_explicitly_pinned_safe_delegated_role_is_accepted(): void
    {
        TransactionMarker::assert($this->pdo(self::row()), 'test-marker', migrationRoles: ['test_coordinator'], migrationLogin: 'test_migrator');
        self::assertTrue(true);
    }

    #[DataProvider('invalidDelegation')]
    public function test_role_and_transaction_invariants_are_fail_closed(array $row, array $roles, ?string $login): void
    {
        $this->expectException(LogicException::class);
        TransactionMarker::assert($this->pdo($row), 'test-marker', migrationRoles: $roles, migrationLogin: $login);
    }

    public static function invalidDelegation(): iterable
    {
        yield 'default denies' => [self::row(), [], null];
        yield 'different role' => [self::row(), ['other_role'], 'test_migrator'];
        yield 'different login' => [self::row(), ['test_coordinator'], 'other_login'];
        yield 'unsafe delegated role' => [array_replace(self::row(), ['safe_delegated_role' => 0]), ['test_coordinator'], 'test_migrator'];
        yield 'unsafe login' => [array_replace(self::row(), ['safe_migration_login' => 0]), ['test_coordinator'], 'test_migrator'];
        yield 'row security disabled' => [array_replace(self::row(), ['row_security_on' => 0]), ['test_coordinator'], 'test_migrator'];
        yield 'marker changed' => [array_replace(self::row(), ['marker' => 'changed']), ['test_coordinator'], 'test_migrator'];
    }

    public function test_role_must_be_reset_before_strict_boundary(): void
    {
        $this->expectException(LogicException::class);
        TransactionMarker::assert($this->pdo(self::row()), 'test-marker');
    }
}
