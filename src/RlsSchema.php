<?php

declare(strict_types=1);

namespace Bugfix666\LaravelPostgresRls;

use Bugfix666\LaravelPostgresRls\Schema\PolicyCommand;
use Bugfix666\LaravelPostgresRls\Schema\PolicyMode;
use Bugfix666\LaravelPostgresRls\Schema\PolicySql;
use Bugfix666\LaravelPostgresRls\Schema\SqlNames;
use Illuminate\Database\Connection;
use LogicException;
use RuntimeException;

/** Migration-time API. SQL predicates are trusted, reviewed migration source, not user input. */
final readonly class RlsSchema
{
    public function __construct(private Connection $connection) {}

    public function enable(string $table): void
    {
        $this->requirePostgres();
        $this->executeAtomically(PolicySql::enable($this->physicalTable($table)));
    }

    /** Explicitly destructive security change; use only for reviewed migration down paths. */
    public function disable(string $table): void
    {
        $this->requirePostgres();
        $this->executeAtomically(PolicySql::disable($this->physicalTable($table)));
    }

    public function createTenantPolicy(string $table, string $name, string $column, string $setting, string $type = 'uuid'): void
    {
        $predicate = SqlNames::identifier($column).' = '.self::settingExpression($setting, $type);
        $this->createPolicy($table, $name, $predicate, $predicate);
    }

    /** Enable FORCE RLS and create the policy atomically on the same connection. */
    public function protectTenantTable(string $table, string $name, string $column, string $setting, string $type = 'uuid'): void
    {
        $this->requirePostgres();
        $physicalTable = $this->physicalTable($table);
        $predicate = SqlNames::identifier($column).' = '.self::settingExpression($setting, $type);

        $this->connection->transaction(function () use ($physicalTable, $name, $predicate): void {
            foreach (PolicySql::enable($physicalTable) as $sql) {
                $this->execute($sql);
            }
            $this->execute(PolicySql::create($physicalTable, $name, $predicate, $predicate));
        });
    }

    public static function settingExpression(string $name, string $type = 'text'): string
    {
        return PolicySql::settingExpression($name, $type);
    }

    /** @param list<string> $roles Explicit PostgreSQL roles, or [] for PUBLIC. */
    public function createPolicy(
        string $table,
        string $name,
        ?string $using = null,
        ?string $check = null,
        PolicyCommand $command = PolicyCommand::All,
        array $roles = [],
        PolicyMode $mode = PolicyMode::Permissive,
    ): void {
        $this->requirePostgres();
        $this->execute(PolicySql::create($this->physicalTable($table), $name, $using, $check, $command, $roles, $mode));
    }

    /** @param list<string>|null $roles null preserves; [] means PUBLIC. */
    public function alterPolicy(string $table, string $name, ?string $using = null, ?string $check = null, ?array $roles = null): void
    {
        $this->requirePostgres();
        $this->execute(PolicySql::alter($this->physicalTable($table), $name, $using, $check, $roles));
    }

    public function dropPolicy(string $table, string $name): void
    {
        $this->requirePostgres();
        $this->execute(PolicySql::drop($this->physicalTable($table), $name));
    }

    /** @param list<string> $statements */
    private function executeAtomically(array $statements): void
    {
        $this->connection->transaction(function () use ($statements): void {
            foreach ($statements as $sql) {
                $this->execute($sql);
            }
        });
    }

    private function execute(string $sql): void
    {
        if (! $this->connection->statement($sql)) {
            throw new RuntimeException('PostgreSQL RLS DDL did not complete successfully.');
        }
    }

    private function physicalTable(string $table): string
    {
        return SqlNames::withTablePrefix($table, $this->connection->getTablePrefix());
    }

    private function requirePostgres(): void
    {
        if ($this->connection->getDriverName() !== 'pgsql') {
            throw new LogicException('PostgreSQL is required for RLS migrations.');
        }
    }
}
