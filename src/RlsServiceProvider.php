<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls;

use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
use Bugfix666\LaravelPostgresRls\Console\CheckRlsStatusCommand;
use Bugfix666\LaravelPostgresRls\Context\RlsContext;
use Bugfix666\LaravelPostgresRls\Context\RlsContextContract;
use Bugfix666\LaravelPostgresRls\Integration\LaravelContext;
use Bugfix666\LaravelPostgresRls\Security\PolicyInspector;
use Bugfix666\LaravelPostgresRls\Security\RlsStatus;
use Closure;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Connection;
use Illuminate\Log\Context\Repository as ContextRepository;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use LogicException;

final class RlsServiceProvider extends ServiceProvider
{
    private static ?Closure $resolver = null;

    public function register(): void
    {
        $existing = Connection::getResolver('pgsql');
        if ($existing !== null && $existing !== self::$resolver) {
            throw new LogicException('A different PostgreSQL connection resolver is registered. RLS requires GuardedPostgresConnection.');
        }
        self::$resolver ??= static function ($pdo, $database, $prefix, $config): GuardedPostgresConnection {
            $connection = new GuardedPostgresConnection($pdo, $database, $prefix, $config);
            if ($connection->usesTransactionPooling()) {
                $connection->poolingSettingNames();
                $connection->poolingSearchPath();
            }

            return $connection;
        };
        Connection::resolverFor('pgsql', self::$resolver);
        $this->mergeConfigFrom(__DIR__.'/../config/postgres-rls.php', 'postgres-rls');
        $this->app->bind(RlsContext::class, static fn (Container $app): RlsContext => new RlsContext(self::connection($app)));
        $this->app->alias(RlsContext::class, RlsContextContract::class);
        $this->app->bind(RlsStatus::class, static fn (Container $app): RlsStatus => new RlsStatus(self::connection($app)));
        $this->app->bind(PolicyInspector::class, static fn (Container $app): PolicyInspector => new PolicyInspector(self::connection($app)));
        $this->app->bind(LaravelContext::class, static function (Container $app): LaravelContext {
            // Log Context uses the queue serialization trait. Check that first to
            // avoid autoloading an unavailable optional integration during discovery.
            if (! trait_exists(SerializesModels::class) || ! class_exists(ContextRepository::class)) {
                throw new LogicException('Laravel Context integration requires the Log and Queue components.');
            }

            return new LaravelContext($app->make(ContextRepository::class));
        });
        // No default IdentityResolverContract: authorization belongs to the consuming application.
        $this->app->bind(RlsSchema::class, static fn (Container $app): RlsSchema => new RlsSchema(self::connection($app)));
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([__DIR__.'/../config/postgres-rls.php' => $this->app->configPath('postgres-rls.php')], 'postgres-rls-config');
            $this->commands([CheckRlsStatusCommand::class]);
        }
    }

    private static function connection(Container $app): Connection
    {
        $name = $app->make('config')->get('postgres-rls.connection');
        if ($name !== null && (! is_string($name) || trim($name) === '')) {
            throw new InvalidArgumentException('RLS connection must be null or a non-empty connection name.');
        }

        return $app->make('db')->connection($name);
    }
}
