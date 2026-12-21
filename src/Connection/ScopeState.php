<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Connection;

use PDO;

/** @internal Only the guards and scope coordinator may mutate ownership state. */
final class ScopeState
{
    public ?string $marker = null;

    public bool $completing = false;

    public ?string $failure = null;

    /** @param list<string> $names */
    public function __construct(public readonly PDO $pdo, public readonly array $names) {}
}
