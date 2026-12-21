<?php

declare(strict_types=1);

// Dependency-free contract checks. Never load this file into Laravel/PHPUnit.
// This is a test double, not PostgreSQL or Illuminate runtime acceptance.

namespace Illuminate\Database {
    class Connection
    {
        public array $policies = [];

        public array $inventory = ['records'];

        public array $sql = [];

        public int $level = 0;

        public function getDriverName(): string
        {
            return 'pgsql';
        }

        public function getTablePrefix(): string
        {
            return '';
        }

        public function transactionLevel(): int
        {
            return $this->level;
        }

        public function getRawReadPdo(): mixed
        {
            return null;
        }

        public function getRawDirectPdo(): mixed
        {
            return null;
        }

        public function getRawPdo(): mixed
        {
            return null;
        }

        public function selectOne(string $sql, array $bindings, bool $read): object
        {
            if ($read) {
                throw new \RuntimeException('Used reader');
            }
            $this->sql[] = [$sql, $bindings];

            return count($bindings) === 1
                ? (object) ['role_name' => 'runtime', 'database_name' => 'fixture', 'same_role' => 1, 'row_security_on' => 1, 'safe_roles' => 1, 'schema_usage' => 1, 'no_temp_privilege' => 1, 'no_temp_schema' => 1]
                : (object) ['oid' => 1, 'enabled' => 1, 'forced' => 1, 'not_owner' => 1, 'safe_grants' => 1];
        }

        public function select(string $sql, array $bindings, bool $read): array
        {
            if ($read) {
                throw new \RuntimeException('Used reader');
            }
            $this->sql[] = [$sql, $bindings];
            if (str_contains($sql, 'exact RLS table inventory') || str_contains($sql, 'c.relrowsecurity OR c.relforcerowsecurity')) {
                return array_map(static fn (string $name): object => (object) ['name' => $name], $this->inventory);
            }

            return $this->policies;
        }

        public function statement(string $sql): bool
        {
            $this->sql[] = $sql;

            return true;
        }
    }
    class PostgresConnection extends Connection {}
}

namespace {
    use Bugfix666\LaravelPostgresRls\Connection\GuardedPostgresConnection;
    use Bugfix666\LaravelPostgresRls\Context\IdentityResolver;
    use Bugfix666\LaravelPostgresRls\Context\RlsContext;
    use Bugfix666\LaravelPostgresRls\RlsSchema;
    use Bugfix666\LaravelPostgresRls\Security\PolicyDefinition;
    use Bugfix666\LaravelPostgresRls\Security\RlsStatus;
    use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
    use Bugfix666\LaravelPostgresRls\Schema\PolicySql;
    use Illuminate\Database\Connection;

    spl_autoload_register(static function (string $class): void {
        $prefix = 'Bugfix666\\LaravelPostgresRls\\';
        if (str_starts_with($class, $prefix)) {
            require __DIR__.'/../../src/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
        }
    });
    $count = 0;
    function check(bool $condition, string $message): void
    {
        global $count;
        if (! $condition) {
            throw new RuntimeException($message);
        }
        $count++;
    }
    function rejects(Closure $operation): void
    {
        try {
            $operation();
        } catch (InvalidArgumentException|LogicException $e) {
            check(true, 'rejected');

            return;
        }
        throw new RuntimeException('Expected rejection');
    }
    $db = new Connection;
    $audit = new RlsStatus($db);
    $expected = ['command' => 'ALL', 'mode' => 'PERMISSIVE', 'roles' => ['PUBLIC'], 'using' => 'true', 'check' => 'true'];
    $policy = ['name' => 'tenant', 'applicable' => 1, 'command' => 'ALL', 'mode' => 'PERMISSIVE', 'roles_json' => '["PUBLIC"]', 'using_expression' => 'true', 'check_expression' => 'true'];
    $db->policies = [(object) $policy];
    $defs = ['records' => ['tenant' => $expected]];
    $inspect = fn (array $definitions = [], bool $strict = true) => array_column($audit->inspect('public', ['records' => ['tenant']], $definitions, $strict)['checks'], 'passed', 'check');
    check(! in_array(false, $inspect($defs), true), 'expected strict pass');
    check(! in_array(false, $inspect([], false), true), 'legacy compatibility');
    check(! $inspect()['public.records full policy definitions configured'], 'no baseline must fail strict');
    foreach (['command' => ['command', 'UPDATE'], 'mode' => ['mode', 'RESTRICTIVE'], 'roles' => ['roles_json', '["runtime"]'], 'using' => ['using_expression', 'false'], 'check' => ['check_expression', null]] as $field => [$column, $drift]) {
        $db->policies = [(object) array_replace($policy, [$column => $drift])];
        check(! $inspect($defs)['public.records.tenant exact '.$field], 'drift '.$field);
    }
    $db->policies = [(object) $policy, (object) array_replace($policy, ['name' => 'unexpected'])];
    check(! $inspect($defs)['public.records exact policy-name inventory'], 'unexpected policy');
    $db->policies = [];
    $report = $inspect($defs);
    check(! $report['public.records exact policy-name inventory'], 'missing policy');
    foreach (array_keys($expected) as $field) {
        check(! $report['public.records.tenant exact '.$field], 'missing field '.$field);
    }
    $db->policies = [(object) array_replace($policy, ['roles_json' => '["z","a"]'])];
    $twoRoles = ['records' => ['tenant' => array_replace($expected, ['roles' => ['a', 'z']])]];
    check(! in_array(false, $inspect($twoRoles), true), 'order independent roles');
    $db->policies = [(object) $policy];
    $whole = fn () => array_column($audit->inspect('public', ['records' => ['tenant']], $defs, true, true)['checks'], 'passed', 'check');
    check($whole()['public exact RLS table inventory'], 'complete schema inventory');
    $db->inventory[] = 'unlisted';
    check(! $whole()['public exact RLS table inventory'], 'unexpected RLS table');
    $db->inventory = [];
    check(! $whole()['public exact RLS table inventory'], 'missing or disabled RLS table');
    $db->inventory = ['records'];
    $before = count($db->sql);
    foreach (['command' => 'BOGUS', 'mode' => 'bogus', 'roles' => [], 'using' => '', 'check' => false] as $field => $bad) {
        rejects(fn () => $inspect(['records' => ['tenant' => array_replace($expected, [$field => $bad])]]));
    }
    rejects(fn () => $inspect(['records' => ['other' => $expected]]));
    rejects(fn () => $inspect(['other' => ['tenant' => $expected]]));
    rejects(fn () => $inspect(['records' => ['tenant' => array_diff_key($expected, ['using' => true])]]));
    rejects(fn () => $audit->inspect('public', ['records' => 'tenant']));
    rejects(fn () => $audit->inspect('public', [0 => ['tenant']]));
    rejects(fn () => $audit->inspect('public', ['records' => ['named' => 'tenant']]));
    rejects(fn () => $audit->inspect('public', ['records' => []], ['records' => 'tenant']));
    rejects(fn () => $audit->inspect('public', ['records' => [false]]));
    rejects(fn () => PolicySql::create('records', 'tenant', 'true', 'true', PolicyCommand::All, ['runtime' => false]));
    rejects(fn () => PolicySql::alter('records', 'tenant', using: 'true', roles: ['runtime' => false]));
    rejects(fn () => PolicySql::create('records', 'tenant', 'true', 'true', PolicyCommand::All, ['runtime', 'runtime']));
    rejects(fn () => PolicySql::alter('records', 'tenant', using: 'true', roles: ['runtime', 'runtime']));
    rejects(fn () => $audit->inspect('public', ['records' => ['tenant', 'tenant']]));
    rejects(fn () => PolicyDefinition::normalize(array_replace($expected, ['roles' => ['PUBLIC', 'PUBLIC']])));
    rejects(fn () => PolicyDefinition::normalize(array_replace($expected, ['command' => 'INSERT'])));
    // PostgreSQL catalog permits implicit predicates: ALL/UPDATE may omit WITH CHECK
    // (USING is reused), while SELECT/DELETE must omit WITH CHECK and INSERT must omit USING.
    check(PolicyDefinition::normalize(array_replace($expected, ['command' => 'UPDATE', 'check' => null]))['check'] === null, 'update may inherit USING for WITH CHECK');
    check(PolicyDefinition::normalize(array_replace($expected, ['command' => 'ALL', 'using' => null, 'check' => null]))['using'] === null, 'ALL may use implicit permissive predicates');
    check(PolicyDefinition::normalize(array_replace($expected, ['command' => 'SELECT', 'using' => null, 'check' => null]))['using'] === null, 'SELECT may omit USING');
    check(PolicyDefinition::normalize(array_replace($expected, ['command' => 'INSERT', 'using' => null]))['check'] === 'true', 'INSERT permits only WITH CHECK');
    rejects(fn () => PolicyDefinition::normalize(array_replace($expected, ['command' => 'INSERT', 'using' => 'true'])));
    rejects(fn () => PolicyDefinition::normalize(array_replace($expected, ['command' => 'SELECT', 'check' => 'true'])));
    rejects(fn () => PolicyDefinition::normalize(array_replace($expected, ['command' => 'DELETE', 'check' => 'true'])));
    check(count($db->sql) === $before, 'invalid configuration ran SQL');
    $schema = new RlsSchema($db);
    $schema->alterPolicy('public.records', 'tenant', using: 'false', roles: []);
    check(end($db->sql) === 'ALTER POLICY "tenant" ON "public"."records" TO PUBLIC USING (false)', 'alter public');
    $schema->alterPolicy('records', 'tenant', check: 'false', roles: ['runtime', 'owner']);
    check(end($db->sql) === 'ALTER POLICY "tenant" ON "records" TO "runtime", "owner" WITH CHECK (false)', 'alter explicit roles');
    $before = count($db->sql);
    rejects(fn () => $schema->alterPolicy('records', 'tenant'));
    rejects(fn () => $schema->alterPolicy('records', 'tenant', using: ' '));
    rejects(fn () => $schema->alterPolicy('records', 'tenant', roles: ['invalid; sql']));
    rejects(fn () => $schema->alterPolicy('records; x', 'tenant', check: 'true'));
    rejects(fn () => $schema->alterPolicy('records', 'tenant', roles: ['role' => 'runtime']));
    check(count($db->sql) === $before, 'invalid alter ran SQL');
    $db = new GuardedPostgresConnection;
    $context = new RlsContext($db);
    rejects(fn () => $context->transactionFor(new IdentityResolver(fn () => throw new LogicException('not authorized')), 'reference', fn () => throw new RuntimeException('callback executed')));
    $db->level = 1;
    rejects(fn () => $context->transactionFor(new IdentityResolver(fn () => throw new RuntimeException('resolver executed inside scope')), 'reference', fn () => null));
    echo "$count standalone contract checks passed (test doubles only).\n";
}
