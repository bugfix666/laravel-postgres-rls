<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls\Console;

use Bugfix666\LaravelPostgresRls\Security\RlsStatus;
use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionResolverInterface;
use InvalidArgumentException;
use LogicException;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

final class CheckRlsStatusCommand extends Command
{
    protected $signature = 'postgres-rls:status
        {--connection= : Runtime database connection (not migrator)}
        {--schema= : Schema to inspect}
        {--table=* : Inspect only these tables (repeatable; configured inventories retained)}
        {--strict-policies : Fail when a selected table has no complete reviewed policy definitions}
        {--json : Emit a machine-readable report}';

    protected $description = 'Audit PostgreSQL runtime role, forced RLS, grants and configured policy inventories.';

    public function handle(ConnectionResolverInterface $connections, Repository $config): int
    {
        try {
            $connection = $this->option('connection') ?? $config->get('postgres-rls.connection');
            $schema = $this->option('schema') ?? $config->get('postgres-rls.status.schema', 'public');
            $tables = $config->get('postgres-rls.status.tables', []);
            $definitions = $config->get('postgres-rls.status.policy_definitions', []);
            $json = (bool) $this->option('json');
            $configuredStrict = $config->get('postgres-rls.status.strict_policies', false);
            if (! is_bool($configuredStrict)) {
                throw new InvalidArgumentException('RLS strict_policies configuration must be a boolean.');
            }
            $strict = $configuredStrict || (bool) $this->option('strict-policies');
            if (($connection !== null && (! is_string($connection) || trim($connection) === '')) || ! is_string($schema) || ! is_array($tables) || ! is_array($definitions)) {
                throw new InvalidArgumentException('Invalid RLS status configuration.');
            }
            $selected = $this->option('table');
            if ($selected !== []) {
                $tables = array_replace(array_fill_keys($selected, []), array_intersect_key($tables, array_fill_keys($selected, true)));
                $definitions = array_intersect_key($definitions, $tables);
                if (! $json) {
                    $this->warn('Targeted audit: only explicitly selected tables will be checked.');
                }
            }
            $resolvedConnection = $connections->connection($connection);
            if (! $resolvedConnection instanceof Connection) {
                throw new LogicException('RLS status requires an Illuminate database Connection.');
            }

            $report = (new RlsStatus($resolvedConnection))->inspect($schema, $tables, $definitions, $strict, completeSchema: $strict && $selected === []);
            $failed = in_array(false, array_column($report['checks'], 'passed'), true);
            if ($json) {
                $this->output->writeln(json_encode($report + ['passed' => ! $failed, 'strict_policies' => $strict, 'targeted' => $selected !== []], JSON_THROW_ON_ERROR), OutputInterface::OUTPUT_RAW);

                return $failed ? self::FAILURE : self::SUCCESS;
            }
            $this->info('PostgreSQL RLS catalog audit: '.$report['database'].' / '.$report['role']);
            $this->table(['Check', 'Result'], array_map(
                static fn (array $check): array => [$check['check'], $check['passed'] ? 'PASS' : 'FAIL'],
                $report['checks'],
            ));
            if (! $strict) {
                $this->warn('Exact definitions are checked only for configured tables; use --strict-policies to require full coverage.');
            }
            $this->warn('Catalog checks do not prove tenant isolation or policy predicate semantics; run real PostgreSQL authorization tests.');
            if ($failed) {
                $this->error('RLS catalog audit failed.');

                return self::FAILURE;
            }
            $this->info('Configured RLS catalog checks passed.');

            return self::SUCCESS;
        } catch (Throwable $error) {
            // Avoid rendering SQL bindings, credentials or sensitive driver messages.
            if ($this->option('json')) {
                $this->output->writeln(json_encode(['passed' => false, 'error' => get_class($error)], JSON_THROW_ON_ERROR), OutputInterface::OUTPUT_RAW);
            } else {
                $this->error('RLS audit could not complete ('.get_class($error).'). Check the runtime connection and configuration.');
            }

            return self::FAILURE;
        }
    }
}
