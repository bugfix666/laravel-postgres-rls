<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Unit;

use Bugfix666\LaravelPostgresRls\RlsSchema;
use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
use Illuminate\Database\Connection;
use InvalidArgumentException;
use LogicException;
use PHPUnit\Framework\TestCase;

final class RlsSchemaTest extends TestCase
{
    public function test_force_rls_and_tenant_policy_use_quoted_identifiers_and_both_predicates(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('');
        $connection->expects(self::once())->method('transaction')->willReturnCallback(static fn ($operation) => $operation());
        $sql = [];
        $connection->expects(self::exactly(3))->method('statement')->willReturnCallback(static function ($statement) use (&$sql): bool {
            $sql[] = $statement;

            return true;
        });
        $schema = new RlsSchema($connection);
        $schema->enable('public.records');
        $schema->createTenantPolicy('public.records', 'tenant_policy', 'tenant_id', 'example.tenant_id');
        $predicate = '"tenant_id" = NULLIF(pg_catalog.current_setting(\'example.tenant_id\', true), \'\')::uuid';
        self::assertSame([
            'ALTER TABLE "public"."records" ENABLE ROW LEVEL SECURITY',
            'ALTER TABLE "public"."records" FORCE ROW LEVEL SECURITY',
            'CREATE POLICY "tenant_policy" ON "public"."records" FOR ALL USING ('.$predicate.') WITH CHECK ('.$predicate.')',
        ], $sql);
    }

    public function test_direct_schema_api_applies_laravel_table_prefix_once(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('app_');
        $connection->expects(self::once())->method('transaction')
            ->willReturnCallback(static fn (\Closure $operation): mixed => $operation());
        $statements = [];
        $connection->expects(self::exactly(3))->method('statement')->willReturnCallback(static function (string $sql) use (&$statements): bool {
            $statements[] = $sql;

            return true;
        });
        (new RlsSchema($connection))->protectTenantTable('public.records', 'tenant', 'tenant_id', 'example.tenant_id');
        $predicate = "\"tenant_id\" = NULLIF(pg_catalog.current_setting('example.tenant_id', true), '')::uuid";
        self::assertSame([
            'ALTER TABLE "public"."app_records" ENABLE ROW LEVEL SECURITY',
            'ALTER TABLE "public"."app_records" FORCE ROW LEVEL SECURITY',
            'CREATE POLICY "tenant" ON "public"."app_records" FOR ALL USING ('.$predicate.') WITH CHECK ('.$predicate.')',
        ], $statements);
    }

    public function test_explicit_role_and_command_specific_policy(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('');
        $connection->expects(self::once())->method('statement')
            ->with('CREATE POLICY "insert_only" ON "records" FOR INSERT TO "runtime_role" WITH CHECK (tenant_id IS NOT NULL)')
            ->willReturn(true);
        (new RlsSchema($connection))->createPolicy('records', 'insert_only', check: 'tenant_id IS NOT NULL', command: PolicyCommand::Insert, roles: ['runtime_role']);
    }

    public function test_identifier_injection_is_rejected_before_sql(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('');
        $connection->expects(self::never())->method('statement');
        $this->expectException(InvalidArgumentException::class);
        (new RlsSchema($connection))->enable('records; DROP TABLE users');
    }

    public function test_cast_injection_is_rejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        RlsSchema::settingExpression('example.tenant_id', 'uuid; DROP TABLE users');
    }

    public function test_implicit_allow_all_policy_is_rejected(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('');
        $connection->expects(self::never())->method('statement');
        $this->expectException(InvalidArgumentException::class);
        (new RlsSchema($connection))->createPolicy('records', 'unsafe');
    }

    public function test_unsupported_database_does_not_silently_create_unprotected_table(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('sqlite');
        $connection->expects(self::never())->method('statement');
        $this->expectException(LogicException::class);
        (new RlsSchema($connection))->enable('records');
    }

    public function test_restrictive_policy_is_explicit(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('');
        $connection->expects(self::once())->method('statement')
            ->with('CREATE POLICY "restrict" ON "records" AS RESTRICTIVE FOR SELECT USING (active)')
            ->willReturn(true);
        (new RlsSchema($connection))->createPolicy('records', 'restrict', using: 'active', command: PolicyCommand::Select, mode: PolicyMode::Restrictive);
    }

    public function test_alter_policy_uses_explicit_fields_and_public_role(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('');
        $connection->expects(self::once())->method('statement')
            ->with('ALTER POLICY "tenant" ON "public"."records" TO PUBLIC USING (false)')
            ->willReturn(true);
        (new RlsSchema($connection))->alterPolicy('public.records', 'tenant', using: 'false', roles: []);
    }

    public function test_empty_alter_is_rejected(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->method('getDriverName')->willReturn('pgsql');
        $connection->method('getTablePrefix')->willReturn('');
        $connection->expects(self::never())->method('statement');
        $this->expectException(InvalidArgumentException::class);
        (new RlsSchema($connection))->alterPolicy('records', 'tenant');
    }
}
