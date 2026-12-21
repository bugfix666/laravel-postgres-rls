<?php

declare(strict_types=1);

// Contract doubles, not Illuminate/PgSQL acceptance.

namespace Illuminate\Support {
    class Fluent
    {
        public function __construct(private array $attributes = []) {}

        public function get(string $key, mixed $default = null): mixed
        {
            return $this->attributes[$key] ?? $default;
        }
    }
}

namespace Illuminate\Database {
    class Connection
    {
        public array $sql = [];

        public bool $fail = false;

        public bool $pretend = false;

        public int $transactions = 0;

        public string $driver = 'pgsql';

        public function getDriverName(): string
        {
            return $this->driver;
        }

        public function getTablePrefix(): string
        {
            return 'prefix_';
        }

        public function pretending(): bool
        {
            return $this->pretend;
        }

        public function statement($sql): bool
        {
            $this->sql[] = $sql;

            return ! $this->fail || ! str_contains($sql, 'CREATE POLICY');
        }

        public function transaction(\Closure $callback)
        {
            $this->transactions++;
            $before = $this->sql;
            try {
                return $callback();
            } catch (\Throwable $e) {
                $this->sql = $before;
                throw $e;
            }
        }
    }
}

namespace Illuminate\Database\Schema {
    use Illuminate\Database\Connection;

    class Blueprint
    {
        protected array $commands = [];

        public function __construct(protected Connection $connection, protected string $table, ?\Closure $callback = null)
        {
            if ($callback) {
                $callback($this);
            }
        }

        public function getTable(): string
        {
            return $this->table;
        }

        public function getCommands(): array
        {
            return $this->commands;
        }

        public function rename($to): void
        {
            $this->commands[] = new \Illuminate\Support\Fluent(['name' => 'rename']);
        }

        public function toSql()
        {
            return ['CREATE TABLE native'];
        }

        public function build()
        {
            foreach ($this->toSql() as $sql) {
                $this->connection->statement($sql);
            }
        }
    }
    class PostgresBuilder
    {
        private \Closure $resolver;

        public function blueprintResolver(\Closure $resolver): void
        {
            $this->resolver = $resolver;
        }

        public function blueprint(Connection $c, string $table, \Closure $callback): Blueprint
        {
            return ($this->resolver)($c, $table, $callback);
        }
    }
}

namespace Illuminate\Log\Context {
    class Repository
    {
        public array $hidden = [];

        public function hasHidden($key): bool
        {
            return array_key_exists($key, $this->hidden);
        }

        public function getHidden($key): mixed
        {
            return $this->hidden[$key] ?? null;
        }

        public function addHidden($key, $value): self
        {
            $this->hidden[$key] = $value;

            return $this;
        }

        public function forgetHidden($key): self
        {
            unset($this->hidden[$key]);

            return $this;
        }
    }
}

namespace Illuminate\Container {
    class Container
    {
        public array $bindings = [];

        private static ?self $instance = null;

        public static function getInstance(): self
        {
            return self::$instance ??= new self;
        }

        public function make($class): object
        {
            return $this->bindings[$class] ?? throw new \LogicException('Unbound');
        }
    }
}

namespace {
    use Bugfix666\LaravelPostgresRls\Context\Identity;
    use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
    use Bugfix666\LaravelPostgresRls\Context\IdentityResolverContract;
    use Bugfix666\LaravelPostgresRls\Context\RlsContextContract;
    use Bugfix666\LaravelPostgresRls\Integration\BlueprintIntegration;
    use Bugfix666\LaravelPostgresRls\Integration\LaravelContext;
    use Bugfix666\LaravelPostgresRls\Integration\QueueMiddleware;
    use Bugfix666\LaravelPostgresRls\Integration\RlsBlueprint;
    use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
    use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
    use Illuminate\Container\Container;
    use Illuminate\Database\Connection;
    use Illuminate\Database\Schema\PostgresBuilder;
    use Illuminate\Log\Context\Repository;

    spl_autoload_register(static function (string $class): void {
        $prefix = 'Bugfix666\\LaravelPostgresRls\\';
        if (str_starts_with($class, $prefix)) {
            require __DIR__.'/../../src/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
        }
    });
    $count = 0;
    function check(bool $ok, string $label): void
    {
        global $count;
        if (! $ok) {
            throw new RuntimeException($label);
        } $count++;
    }
    function reject(Closure $operation): void
    {
        try {
            $operation();
        } catch (LogicException|InvalidArgumentException|RuntimeException|TypeError) {
            check(true, 'rejection');

            return;
        } throw new Exception('Expected rejection');
    }
    foreach ([[], ['bad' => 'a'], ['test.tenant' => 1], ['test.tenant' => null], ['test.tenant' => "a\0b"], ['laravel_rls.scope_token' => 'a'], [0 => 'a']] as $invalid) {
        reject(fn () => new Identity($invalid));
    }
    $identity = new Identity(['test.tenant' => 'secret-synthetic']);
    $copy = $identity->settings();
    $copy['test.tenant'] = 'b';
    check($identity->settings() === ['test.tenant' => 'secret-synthetic'], 'immutable settings');
    $value = 'a';
    $referenced = new Identity(['test.tenant' => &$value]);
    $value = 'b';
    check($referenced->settings() === ['test.tenant' => 'a'], 'detached reference');
    check($identity->__debugInfo() === ['settings' => '[redacted]'], 'redacted debug');
    reject(fn () => serialize($identity));
    $references = [];
    $resolver = new IdentityResolver(function (string $reference) use (&$references): Identity {
        $references[] = $reference;
        if ($reference === 'revoked') {
            throw new LogicException('Revoked');
        }

        return new Identity(['test.tenant' => $reference]);
    });
    foreach (['', '  ', "x\0y", "x\ny", str_repeat('a', 513)] as $invalid) {
        reject(fn () => $resolver->resolve($invalid));
    }
    check($references === [], 'invalid references never authorized');
    check($resolver->resolve('a')->settings() === ['test.tenant' => 'a'], 'resolve');
    check($resolver->resolve('b')->settings() === ['test.tenant' => 'b'], 'resolve again');
    reject(fn () => $resolver->resolve('revoked'));
    check($references === ['a', 'b', 'revoked'], 'no resolver cache');
    $repo = new Repository;
    $ctx = new LaravelContext($repo);
    check($ctx->reference() === null, 'empty');
    $ctx->withReference('a', function () use ($ctx, $repo): void {
        check($ctx->reference() === 'a', 'outer hint');
        check(array_values($repo->hidden) === ['a'], 'only hint');
        reject(fn () => $ctx->withReference('b', function () use ($ctx): never {
            check($ctx->reference() === 'b', 'inner hint');
            throw new LogicException('error');
        }));
        check($ctx->reference() === 'a', 'restore after exception');
    });
    check($repo->hidden === [], 'cleanup');
    $repo->addHidden('laravel-postgres-rls.identity-reference', ['test.tenant' => 'fake']);
    reject(fn () => $ctx->reference());
    $ctx->clear();
    // Queue contract double checks actual resolver delegation. Real transaction integration is covered separately.
    $rls = new class implements RlsContextContract
    {
        public array $settings = [];

        public int $runs = 0;

        public function supportsRls(): bool
        {
            return true;
        }

        public function setLocal(string $name, string $value): void
        {
            throw new Exception;
        }

        public function setManyLocal(array $settings): void
        {
            throw new Exception;
        }

        public function setSession(string $name, string $value): void
        {
            throw new Exception;
        }

        public function setManySession(array $settings): void
        {
            throw new Exception;
        }

        public function clear(array $names): void
        {
            throw new Exception;
        }

        public function runIsolatedSession(array $names, Closure $operation): mixed
        {
            throw new Exception;
        }

        public function transaction(array $settings, Closure $operation): mixed
        {
            $this->settings = $settings;
            $this->runs++;
            try {
                return $operation();
            } finally {
                $this->settings = [];
            }
        }

        public function transactionFor(IdentityResolverContract $resolver, string $reference, Closure $operation): mixed
        {
            return $this->transaction($resolver->resolve($reference)->settings(), $operation);
        }
    };
    Container::getInstance()->bindings = [LaravelContext::class => $ctx, IdentityResolverContract::class => $resolver, RlsContextContract::class => $rls];
    $job = new stdClass;
    $repo->addHidden('laravel-postgres-rls.identity-reference', 'stale-other-tenant');
    $middleware = new QueueMiddleware('b');
    check($middleware->handle($job, function ($actual) use ($job, $rls, $ctx): int {
        check($actual === $job, 'job');
        check($ctx->reference() === 'b', 'job hint');
        check($rls->settings === ['test.tenant' => 'b'], 'fresh authorized settings');

        return 42;
    }) === 42, 'job result');
    check($rls->settings === [] && $repo->hidden === [], 'job cleanup');
    reject(fn () => (new QueueMiddleware('revoked'))->handle($job, fn () => throw new Exception('should not execute')));
    check($rls->runs === 1 && $repo->hidden === [], 'revoked before scope');
    reject(fn () => $middleware->handle($job, fn () => throw new RuntimeException('worker failed')));
    check($rls->runs === 2 && $repo->hidden === [], 'exception cleanup');
    unset(Container::getInstance()->bindings[IdentityResolverContract::class]);
    reject(fn () => $middleware->handle($job, fn () => throw new Exception('should not execute')));
    check($rls->runs === 2 && $repo->hidden === [], 'missing resolver fails closed');
    $db = new Connection;
    $builder = BlueprintIntegration::install(new PostgresBuilder);
    $blueprint = $builder->blueprint($db, 'public.records', fn (RlsBlueprint $b) => $b->protectTenant('tenant', 'tenant_id', 'test.tenant'));
    $predicate = '"tenant_id" = NULLIF(pg_catalog.current_setting(\'test.tenant\', true), \'\')::uuid';
    $expected = ['CREATE TABLE native', 'ALTER TABLE "public"."prefix_records" ENABLE ROW LEVEL SECURITY', 'ALTER TABLE "public"."prefix_records" FORCE ROW LEVEL SECURITY', 'CREATE POLICY "tenant" ON "public"."prefix_records" FOR ALL USING ('.$predicate.') WITH CHECK ('.$predicate.')'];
    check($db->sql === [], 'declaration does not execute');
    check($blueprint->toSql() === $expected, 'native DDL then RLS DDL');
    $blueprint->build();
    check($db->transactions === 1 && $db->sql === $expected, 'atomic build');
    $db->sql = [];
    $db->fail = true;
    reject(fn () => $blueprint->build());
    check($db->sql === [], 'rollback on policy failure');
    $db->fail = false;
    $db->pretend = true;
    $blueprint->build();
    check($db->transactions === 2 && $db->sql === $expected, 'pretend does not open transaction');
    $db->pretend = false;
    $alter = $builder->blueprint($db, 'records', function (RlsBlueprint $b): void {
        $b->createRlsPolicy('read', using: 'true', command: PolicyCommand::Select, roles: ['runtime'], mode: PolicyMode::Restrictive);
        $b->alterRlsPolicy('read', using: 'false', roles: []);
        $b->dropRlsPolicy('read');
        $b->disableRls();
    });
    check(array_slice($alter->toSql(), 1) === ['CREATE POLICY "read" ON "prefix_records" AS RESTRICTIVE FOR SELECT TO "runtime" USING (true)', 'ALTER POLICY "read" ON "prefix_records" TO PUBLIC USING (false)', 'DROP POLICY IF EXISTS "read" ON "prefix_records"', 'ALTER TABLE "prefix_records" NO FORCE ROW LEVEL SECURITY', 'ALTER TABLE "prefix_records" DISABLE ROW LEVEL SECURITY'], 'all commands');
    reject(fn () => $builder->blueprint($db, 'records; drop', fn (RlsBlueprint $b) => $b->enableRls()));
    reject(fn () => $builder->blueprint($db, 'records', fn (RlsBlueprint $b) => $b->createRlsPolicy('invalid')));
    reject(fn () => $builder->blueprint($db, 'records', fn (RlsBlueprint $b) => $b->protectTenant('bad;sql', 'tenant_id', 'test.tenant')));
    $renamed = $builder->blueprint($db, 'records', function (RlsBlueprint $b): void {
        $b->rename('other');
        $b->enableRls();
    });
    reject(fn () => $renamed->toSql());
    $db->driver = 'sqlite';
    reject(fn () => $builder->blueprint($db, 'records', fn (RlsBlueprint $b) => $b->enableRls()));
    reject(fn () => \Bugfix666\LaravelPostgresRls\Schema\SqlNames::withTablePrefix('', 'app_'));
    check(\Bugfix666\LaravelPostgresRls\Schema\SqlNames::withTablePrefix('public.records', 'app_') === 'public.app_records', 'prefix preserves schema and table');
    echo "$count architecture integration contract checks passed (test doubles only).\n";
}
