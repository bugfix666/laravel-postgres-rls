<?php

declare(strict_types=1);

use Bugfix666\LaravelPostgresRls\Security\PolicyBaseline;

// Standalone tooling: no Laravel bootstrap or database access.
spl_autoload_register(static function (string $class): void {
    $prefix = 'Bugfix666\\LaravelPostgresRls\\';
    if (str_starts_with($class, $prefix)) {
        require __DIR__.'/../src/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
    }
});

if ($argc !== 4 || ! in_array($argv[1], ['candidate', 'check'], true)) {
    fwrite(STDERR, "Usage: php tools/policy-baseline.php candidate|check trusted-inventory.php input.json\n");
    exit(2);
}
try {
    // Only pass a trusted, checked-in PHP inventory. Never load user-uploaded PHP.
    $config = require $argv[2];
    $json = file_get_contents($argv[3]);
    if ($json === false || ! is_array($config['status']['tables'] ?? null)) {
        throw new RuntimeException('Inventory or input JSON is unavailable.');
    }
    $definitions = PolicyBaseline::decode($json, $config['status']['tables'], $argv[1] === 'check');
    if ($argv[1] === 'candidate') {
        echo PolicyBaseline::encode($definitions);
    } else {
        fwrite(STDERR, 'Canonical baseline covers '.count($definitions)." tables. Predicate review is still required.\n");
    }
} catch (Throwable $error) {
    fwrite(STDERR, 'Baseline rejected ('.get_class($error).").\n");
    exit(1);
}
