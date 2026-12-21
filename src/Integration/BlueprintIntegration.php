<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Integration;

use Closure;
use Illuminate\Database\Connection;
use Illuminate\Database\Schema\PostgresBuilder;

/** Per-builder registration, without global Blueprint macros or a replacement SQL grammar. */
final class BlueprintIntegration
{
    public static function install(PostgresBuilder $builder): PostgresBuilder
    {
        $builder->blueprintResolver(static fn (Connection $connection, string $table, ?Closure $callback = null): RlsBlueprint => new RlsBlueprint($connection, $table, $callback));

        return $builder;
    }
}
