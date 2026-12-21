<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Tests\Unit;

use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Context\Identity;
use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
use Bugfix666\LaravelPostgresRls\Integration\LaravelContext;
use Bugfix666\LaravelPostgresRls\Integration\RlsBlueprint;
use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Log\Context\Repository;
use LogicException;
use PHPUnit\Framework\TestCase;

final class ArchitectureIntegrationTest extends TestCase
{
    public function test_identity_is_immutable_and_cannot_be_serialized(): void
    {
        $identity = new Identity(['example.tenant_id' => 'a']);
        $settings = $identity->settings();
        $settings['example.tenant_id'] = 'b';
        self::assertSame(['example.tenant_id' => 'a'], $identity->settings());
        self::assertSame(['settings' => '[redacted]'], $identity->__debugInfo());
        $this->expectException(LogicException::class);
        serialize($identity);
    }

    public function test_laravel_context_only_contains_reference_and_unwinds_on_failure(): void
    {
        $repo = new Repository($this->createStub(Dispatcher::class));
        $context = new LaravelContext($repo);
        self::assertNull($context->reference());
        $context->withReference('outer', function () use ($context, $repo): void {
            self::assertSame(['laravel-postgres-rls.identity-reference' => 'outer'], $repo->allHidden());
            try {
                $context->withReference('inner', function () use ($context): never {
                    self::assertSame('inner', $context->reference());
                    throw new LogicException('failed');
                });
                self::fail('Exception not propagated');
            } catch (LogicException $error) {
                self::assertSame('failed', $error->getMessage());
            }
            self::assertSame('outer', $context->reference());
        });
        self::assertSame([], $repo->allHidden());
    }

    public function test_native_blueprint_resolver_compiles_native_create_before_rls(): void
    {
        // Laravel pretend mode must not open a PDO or commit a transaction.
        $connection = new GuardedPostgresConnection(static fn () => throw new LogicException('PDO opened'), '', 'prefix_', ['driver' => 'pgsql']);
        $statements = $connection->pretend(function () use ($connection): void {
            $connection->getSchemaBuilder()->create('public.records', function (RlsBlueprint $table): void {
                $table->uuid('tenant_id');
                $table->protectTenant('tenant', 'tenant_id', 'example.tenant_id');
                $table->createRlsPolicy('read', using: 'true', command: PolicyCommand::Select);
            });
        });
        $sql = array_column($statements, 'query');
        self::assertCount(5, $sql);
        self::assertStringStartsWith('create table', strtolower($sql[0]));
        self::assertSame('ALTER TABLE "public"."prefix_records" ENABLE ROW LEVEL SECURITY', $sql[1]);
        self::assertSame('ALTER TABLE "public"."prefix_records" FORCE ROW LEVEL SECURITY', $sql[2]);
        self::assertStringStartsWith('CREATE POLICY "tenant" ON "public"."prefix_records"', $sql[3]);
        self::assertStringContainsString(' FOR SELECT USING (true)', $sql[4]);
    }

    public function test_resolver_revalidates_each_reference(): void
    {
        $active = true;
        $resolver = new IdentityResolver(static function (string $reference) use (&$active): Identity {
            if (! $active) {
                throw new LogicException('membership revoked');
            }

            return new Identity(['example.tenant_id' => $reference]);
        });
        self::assertSame(['example.tenant_id' => 'a'], $resolver->resolve('a')->settings());
        $active = false;
        $this->expectExceptionMessage('membership revoked');
        $resolver->resolve('a');
    }
}
