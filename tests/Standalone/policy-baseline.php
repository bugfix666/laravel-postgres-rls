<?php

declare(strict_types=1);

use Bugfix666\LaravelPostgresRls\Security\PolicyBaseline;

spl_autoload_register(static function (string $class): void {
    $prefix = 'Bugfix666\\LaravelPostgresRls\\';
    if (str_starts_with($class, $prefix)) {
        require __DIR__.'/../../src/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
    }
});
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    if (! $ok) {
        throw new RuntimeException($message);
    }
    $count++;
};
$reject = static function (string $json, array $inventory, bool $canonical = true) use ($assert): void {
    try {
        PolicyBaseline::decode($json, $inventory, $canonical);
    } catch (InvalidArgumentException|JsonException) {
        $assert(true, 'rejected');

        return;
    }
    throw new RuntimeException('Unexpectedly accepted baseline');
};
$inventory = ['zeta' => ['read', 'insert'], 'alpha' => ['tenant']];
$policy = ['command' => 'SELECT', 'mode' => 'PERMISSIVE', 'roles' => ['z', 'a'], 'using' => '(tenant_id = 1)', 'check' => null];
$insert = ['command' => 'INSERT', 'mode' => 'RESTRICTIVE', 'roles' => ['a'], 'using' => null, 'check' => '(tenant_id = 1)'];
$data = ['zeta' => ['read' => $policy, 'insert' => $insert], 'alpha' => ['tenant' => $policy]];
$normalized = PolicyBaseline::decode(json_encode($data, JSON_THROW_ON_ERROR), $inventory, false);
$canonical = PolicyBaseline::encode($normalized);
$assert(array_keys($normalized) === ['alpha', 'zeta'], 'table sorting');
$assert(array_keys($normalized['zeta']) === ['insert', 'read'], 'policy sorting');
$assert($normalized['zeta']['read']['roles'] === ['a', 'z'], 'role sorting');
$assert(PolicyBaseline::decode($canonical, $inventory) === $normalized, 'round trip');
$assert(str_ends_with($canonical, "\n"), 'newline');
$reject(json_encode($data, JSON_THROW_ON_ERROR), $inventory);
$reject(str_replace("\n", "\r\n", $canonical), $inventory);
$reject(rtrim($canonical), $inventory);
$reject('{', $inventory);
$reject('null', $inventory);
$reject('[]', $inventory);
$reject($canonical, []);
$reject($canonical, ['alpha' => ['tenant'], 'zeta' => 'read']);
$reject($canonical, ['alpha' => ['tenant'], 'zeta' => [['read'], 'insert']]);
$reject($canonical, ['alpha' => ['tenant'], 1 => ['read', 'insert']]);
$reject($canonical, ['alpha' => ['tenant'], 'zeta' => []]);
$reject($canonical, ['alpha' => ['tenant'], 'zeta' => ['read', 'read']]);
foreach (['alpha', 'zeta'] as $table) {
    $changed = $data;
    unset($changed[$table]);
    $reject(json_encode($changed), $inventory, false);
    foreach ($data[$table] as $name => $definition) {
        $changed = $data;
        unset($changed[$table][$name]);
        $reject(json_encode($changed), $inventory, false);
        $changed = $data;
        $changed[$table]['unexpected'] = $definition;
        $reject(json_encode($changed), $inventory, false);
        foreach (array_keys($definition) as $key) {
            $changed = $data;
            unset($changed[$table][$name][$key]);
            $reject(json_encode($changed), $inventory, false);
        }
    }
}
$changed = $data;
$changed['unexpected'] = $data['alpha'];
$reject(json_encode($changed), $inventory, false);
$changed = $data;
$changed['alpha']['tenant']['command'] = 'ALLL';
$reject(json_encode($changed), $inventory, false);
$changed = $data;
$changed['alpha']['tenant']['roles'] = ['a', 'a'];
$reject(json_encode($changed), $inventory, false);
$changed = $data;
$changed['zeta']['insert']['using'] = 'true';
$reject(json_encode($changed), $inventory, false);
$reject(str_replace('"command": "SELECT"', '"command": "DELETE", "command": "SELECT"', $canonical), $inventory);
$reject(str_replace('"alpha": {', '"alpha": {}, "alpha": {', $canonical), $inventory);
// Validation is not a predicate review: a well-formed weakened predicate is
// deliberately not silently rejected by this structural tool.
$changed = $data;
$changed['alpha']['tenant']['using'] = 'true';
$assert(PolicyBaseline::decode(json_encode($changed), $inventory, false)['alpha']['tenant']['using'] === 'true', 'no semantic claim');
echo "Policy baseline: $count checks passed.\n";
