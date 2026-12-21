<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Unit;

use Bugfix666\LaravelPostgresRls\Security\RlsStatus;
use Illuminate\Database\Connection;
use InvalidArgumentException;
use LogicException;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class RlsStatusTest extends TestCase
{
    public function test_empty_table_inventory_is_not_a_successful_audit(): void
    {
        $connection = $this->connection();
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(InvalidArgumentException::class);
        (new RlsStatus($connection))->inspect('public', []);
    }

    public function test_non_postgres_is_rejected_without_sql(): void
    {
        $connection = $this->connection();
        $connection->method('getDriverName')->willReturn('sqlite');
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(LogicException::class);
        (new RlsStatus($connection))->inspect('public', ['records' => []]);
    }

    public function test_catalog_checks_reject_unexpected_policy_names_and_unsafe_roles(): void
    {
        $connection = $this->connection();
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $connection->expects(self::exactly(2))->method('selectOne')->willReturnCallback(static function (string $sql, array $bindings, bool $read): object {
            self::assertFalse($read);
            if ($bindings === ['public']) {
                self::assertStringContainsString('MEMBER', $sql);

                return (object) ['role_name' => 'runtime', 'database_name' => 'test', 'same_role' => 1, 'row_security_on' => 1, 'safe_roles' => 0, 'schema_usage' => 1, 'no_temp_privilege' => 1, 'no_temp_schema' => 1];
            }
            self::assertSame(['public', 'records'], $bindings);

            return (object) ['oid' => 1, 'enabled' => 1, 'forced' => 1, 'not_owner' => 1, 'safe_grants' => 1];
        });
        $connection->expects(self::once())->method('select')->willReturnCallback(static function (string $sql, array $bindings, bool $read): array {
            self::assertFalse($read);
            self::assertSame([1], $bindings);

            return [(object) ['name' => 'tenant', 'applicable' => 1], (object) ['name' => 'unexpected', 'applicable' => 1]];
        });
        $report = (new RlsStatus($connection))->inspect('public', ['records' => ['tenant']]);
        $checks = array_column($report['checks'], 'passed', 'check');
        self::assertFalse($checks['No dangerous role attributes, memberships or effective database/schema grants']);
        self::assertFalse($checks['public.records exact policy-name inventory']);
        self::assertTrue($checks['public.records applicable permissive policy exists']);
    }

    public function test_missing_table_is_explicit_failure_without_policy_query(): void
    {
        $connection = $this->connection();
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $connection->expects(self::exactly(2))->method('selectOne')->willReturnOnConsecutiveCalls(
            (object) ['role_name' => 'runtime', 'database_name' => 'test', 'same_role' => 1, 'row_security_on' => 1, 'safe_roles' => 1, 'schema_usage' => 1, 'no_temp_privilege' => 1, 'no_temp_schema' => 1],
            null,
        );
        $connection->expects(self::never())->method('select');
        $report = (new RlsStatus($connection))->inspect('public', ['missing' => []]);
        self::assertFalse(array_column($report['checks'], 'passed', 'check')['public.missing exists as a table']);
    }

    public function test_strict_audit_detects_every_definition_field_and_missing_baseline(): void
    {
        $expected = ['command' => 'ALL', 'mode' => 'PERMISSIVE', 'roles' => ['PUBLIC'], 'using' => 'true', 'check' => 'true'];
        $actual = ['command' => 'ALL', 'mode' => 'PERMISSIVE', 'roles_json' => '["PUBLIC"]', 'using_expression' => 'true', 'check_expression' => 'true'];
        foreach ([null, 'command', 'mode', 'roles', 'using', 'check', 'missing'] as $drift) {
            $row = $actual;
            match ($drift) {
                'command' => $row['command'] = 'UPDATE',
                'mode' => $row['mode'] = 'RESTRICTIVE',
                'roles' => $row['roles_json'] = '["runtime"]',
                'using' => $row['using_expression'] = 'false',
                'check' => $row['check_expression'] = null,
                default => null,
            };
            $connection = $this->createStub(Connection::class);
            $connection->method('getTablePrefix')->willReturn('');
            $connection->method('getDriverName')->willReturn('pgsql');
            $connection->method('transactionLevel')->willReturn(0);
            $connection->method('selectOne')->willReturnOnConsecutiveCalls(
                (object) ['role_name' => 'runtime', 'database_name' => 'test', 'same_role' => 1, 'row_security_on' => 1, 'safe_roles' => 1, 'schema_usage' => 1, 'no_temp_privilege' => 1, 'no_temp_schema' => 1],
                (object) ['oid' => 1, 'enabled' => 1, 'forced' => 1, 'not_owner' => 1, 'safe_grants' => 1],
            );
            $connection->method('select')->willReturn([(object) ($row + ['name' => 'tenant', 'applicable' => 1])]);
            $report = (new RlsStatus($connection))->inspect('public', ['records' => ['tenant']], $drift === 'missing' ? [] : ['records' => ['tenant' => $expected]], true);
            $checks = array_column($report['checks'], 'passed', 'check');
            if ($drift === null) {
                self::assertNotContains(false, $checks);
            } elseif ($drift === 'missing') {
                self::assertFalse($checks['public.records full policy definitions configured']);
            } else {
                self::assertFalse($checks['public.records.tenant exact '.$drift]);
            }
        }
    }

    public function test_catalog_audit_uses_physical_prefixed_table_but_logical_inventory(): void
    {
        // This test overrides the default Laravel table prefix.
        $connection = $this->connection('app_');
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('transactionLevel')->willReturn(0);
        $connection->expects(self::exactly(2))->method('selectOne')->willReturnCallback(static function (string $sql, array $bindings, bool $read): object {
            self::assertFalse($read);
            if ($bindings === ['public']) {
                return (object) ['role_name' => 'runtime', 'database_name' => 'test', 'same_role' => 1, 'row_security_on' => 1, 'safe_roles' => 1, 'schema_usage' => 1, 'no_temp_privilege' => 1, 'no_temp_schema' => 1];
            }
            self::assertSame(['public', 'app_records'], $bindings);

            return (object) ['oid' => 1, 'enabled' => 1, 'forced' => 1, 'not_owner' => 1, 'safe_grants' => 1];
        });
        $connection->expects(self::exactly(2))->method('select')->willReturnCallback(static function (string $sql, array $bindings, bool $read): array {
            self::assertFalse($read);
            if (str_contains($sql, 'pg_policy')) {
                return [];
            }
            self::assertSame(['public'], $bindings);

            return [(object) ['name' => 'app_records']];
        });

        $report = (new RlsStatus($connection))->inspect('public', ['records' => []], completeSchema: true);
        $checks = array_column($report['checks'], 'passed', 'check');
        self::assertTrue($checks['public exact RLS table inventory']);
        self::assertTrue($checks['public.app_records exists as a table']);
    }

    public function test_incomplete_baseline_is_rejected_before_queries(): void
    {
        $connection = $this->connection();
        $connection->expects(self::never())->method('selectOne');
        $this->expectException(InvalidArgumentException::class);
        (new RlsStatus($connection))->inspect('public', ['records' => ['tenant', 'another']], ['records' => ['tenant' => ['command' => 'ALL', 'mode' => 'PERMISSIVE', 'roles' => ['PUBLIC'], 'using' => 'true', 'check' => 'true']]], true);
    }

    private function connection(string $prefix = ''): Connection&MockObject
    {
        $connection = $this->createMock(Connection::class);
        // Laravel connections use an empty prefix unless one is explicitly configured.
        $connection->method('getTablePrefix')->willReturn($prefix);

        return $connection;
    }

}
